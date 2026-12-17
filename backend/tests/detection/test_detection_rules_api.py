"""IDS rule & AV signature CRUD/API validation, import/export, engines & summary."""
from __future__ import annotations

from sqlalchemy import select

from app.models.signature import AvSignature, IdsRule

IDS_BASE = "/api/v1/detection/ids-rules"
AV_BASE = "/api/v1/detection/av-signatures"


def _ids_payload(**over):
    body = {
        "name": "Custom test rule",
        "description": "custom rule for tests",
        "category": "sqli",
        "severity": "medium",
        "protocol": "http",
        "pattern_type": "contains",
        "pattern": "CUSTOM-TEST-MARKER",
        "alert_type": "custom_test",
        "tags": ["custom-test"],
    }
    body.update(over)
    return body


def _av_payload(**over):
    body = {
        "name": "Custom AV string rule",
        "description": "custom av for tests",
        "malware_family": "TestFamily",
        "severity": "high",
        "match_type": "string",
        "pattern": "CUSTOM-AV-MARKER-STRING",
        "alert_type": "malware",
    }
    body.update(over)
    return body


# ---------------------------------------------------------------------------
# IDS rules
# ---------------------------------------------------------------------------
def test_ids_rule_crud_and_auto_sid(client, db_session, analyst_headers, viewer_headers):
    # viewer cannot create / delete / patch
    r = client.post(IDS_BASE, json=_ids_payload(), headers=viewer_headers)
    assert r.status_code == 403

    r = client.post(IDS_BASE, json=_ids_payload(), headers=analyst_headers)
    assert r.status_code == 201, r.text
    rule = r.json()
    sid = int(rule["sid"])
    assert sid >= 100000
    assert rule["is_builtin"] is False
    assert rule["source"] == "custom"
    assert rule["version"] == 1
    assert rule["enabled"] is True
    assert rule["action"] == "alert"
    assert rule["confidence"] == 60
    assert rule["created_by"] is not None
    first_id = rule["id"]

    # second rule gets a strictly larger never-reused sid, even after deletion
    r2 = client.post(IDS_BASE, json=_ids_payload(name="Custom rule 2", pattern="SECOND-MARKER"), headers=analyst_headers)
    assert r2.status_code == 201
    sid2 = int(r2.json()["sid"])
    assert sid2 > sid
    assert client.delete(IDS_BASE + "/" + str(r2.json()["id"]), headers=analyst_headers).status_code == 204
    r3 = client.post(IDS_BASE, json=_ids_payload(name="Custom rule 3", pattern="THIRD-MARKER"), headers=analyst_headers)
    assert r3.status_code == 201
    assert int(r3.json()["sid"]) > sid2

    # get
    got = client.get(IDS_BASE + "/" + str(first_id), headers=viewer_headers)
    assert got.status_code == 200 and got.json()["sid"] == rule["sid"]

    # patch custom: content change bumps version
    p = client.patch(IDS_BASE + "/" + str(first_id), json={"pattern": "UPDATED-MARKER", "severity": "high"}, headers=analyst_headers)
    assert p.status_code == 200, p.text
    upd = p.json()
    assert upd["pattern"] == "UPDATED-MARKER"
    assert upd["severity"] == "high"
    assert upd["version"] == 2
    assert upd["sid"] == rule["sid"]

    # protected fields cannot be changed
    for protected in ({"sid": "999999"}, {"is_builtin": True}, {"source": "builtin"}, {"version": 99}):
        rr = client.patch(IDS_BASE + "/" + str(first_id), json=protected, headers=analyst_headers)
        assert rr.status_code in (409, 422), (protected, rr.status_code, rr.text)

    # filters / list / sort
    lst = client.get(IDS_BASE, params={"source": "custom", "q": "UPDATED-MARKER"}, headers=viewer_headers).json()
    assert any(it["id"] == first_id for it in lst["items"])
    assert all(it["source"] == "custom" for it in lst["items"])

    # delete custom
    assert client.delete(IDS_BASE + "/" + str(first_id), headers=viewer_headers).status_code == 403
    assert client.delete(IDS_BASE + "/" + str(first_id), headers=analyst_headers).status_code == 204
    assert client.get(IDS_BASE + "/" + str(first_id), headers=viewer_headers).status_code == 404
    assert db_session.scalar(select(IdsRule).where(IdsRule.sid == rule["sid"])) is None


def test_ids_rule_validation_errors(client, analyst_headers):
    bad_cases = [
        {"name": ""},
        {"severity": "urgent"},
        {"protocol": "ftp"},
        {"pattern_type": "pcre", "pattern": "/abc/i"},
        {"pattern_type": "regex", "pattern": "(unclosed"},
        {"pattern": ""},
        {"confidence": 150},
        {"pattern_type": "glob"},
        {"match": {"unknown_key": 1}},
        {"match": {"methods": "GET"}},
        {"match": {"direction": "sideways"}},
        {"sid": "123456", "name": "explicit sid"},
    ]
    for case in bad_cases:
        body = _ids_payload(**case)
        if case.get("pattern_type") == "pcre" and "pattern" not in case:
            body["pattern"] = "/abc/i"
        r = client.post(IDS_BASE, json=body, headers=analyst_headers)
        assert r.status_code == 422, (case, r.status_code, r.text)
        assert "error" in r.json()

    # valid regex with match scope accepted
    ok = _ids_payload(name="Valid regex rule", pattern_type="regex", pattern=r"passwd=+\d+", match={"methods": ["GET"], "dst_ports": [80, 443], "content_types": ["text/html"], "headers": {"User-Agent": "curl"}})
    r = client.post(IDS_BASE, json=ok, headers=analyst_headers)
    assert r.status_code == 201, r.text
    assert r.json()["match"]["methods"] == ["GET"]


def test_builtin_ids_rule_immutable_rules(client, analyst_headers, viewer_headers):
    items = client.get(IDS_BASE, params={"is_builtin": True, "page_size": 1}, headers=viewer_headers).json()["items"]
    rid = items[0]["id"]

    # builtin: only enabled/severity/confidence may change
    r = client.patch(IDS_BASE + "/" + str(rid), json={"pattern": "hacked"}, headers=analyst_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["details"]["reason"] == "builtin_immutable"
    r = client.patch(IDS_BASE + "/" + str(rid), json={"enabled": False, "severity": "low", "confidence": 12}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["enabled"] is False and body["severity"] == "low" and body["confidence"] == 12
    assert body["is_builtin"] is True
    # restore
    assert client.patch(IDS_BASE + "/" + str(rid), json={"enabled": True, "severity": items[0]["severity"], "confidence": items[0]["confidence"]}, headers=analyst_headers).status_code == 200

    # builtin cannot be deleted
    d = client.delete(IDS_BASE + "/" + str(rid), headers=analyst_headers)
    assert d.status_code == 409


def test_ids_rule_import_export(client, db_session, analyst_headers, viewer_headers):
    rules = [
        _ids_payload(name="Import 1", pattern="IMPORT-MARKER-ONE"),
        _ids_payload(name="Import 2", pattern="IMPORT-MARKER-TWO", severity="high"),
        _ids_payload(name="Import 3 bad", pattern_type="regex", pattern="(["),
    ]
    # dry run
    dry = client.post(IDS_BASE + "/import", json={"rules": rules, "dry_run": True}, headers=analyst_headers)
    assert dry.status_code == 200, dry.text
    body = dry.json()
    assert body["dry_run"] is True
    assert body["total"] == 3
    assert body["created"] == 2 and body["failed"] == 1 and body["skipped"] == 0
    assert body["errors"] and body["errors"][0]["index"] == 2
    assert db_session.scalar(select(IdsRule).where(IdsRule.name == "Import 1")) is None

    # real import
    r = client.post(IDS_BASE + "/import", json={"rules": rules, "mode": "skip"}, headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == 2 and body["failed"] == 1
    db_session.expire_all()
    i1 = db_session.scalar(select(IdsRule).where(IdsRule.name == "Import 1"))
    assert i1 is not None and i1.source == "custom" and i1.is_builtin is False
    assert int(i1.sid) >= 100000

    # re-import with mode=skip skips existing, upsert updates
    rules2 = [
        {**_ids_payload(name="Import 1 changed", pattern="IMPORT-MARKER-ONE-V2"), "sid": i1.sid},
        _ids_payload(name="Import 4", pattern="IMPORT-MARKER-FOUR"),
    ]
    res = client.post(IDS_BASE + "/import", json={"rules": rules2, "mode": "skip"}, headers=analyst_headers).json()
    assert res["created"] == 1 and res["skipped"] == 1
    res = client.post(IDS_BASE + "/import", json={"rules": rules2, "mode": "upsert"}, headers=analyst_headers).json()
    assert res["updated"] == 1 and res["created"] == 1 and res["skipped"] == 0
    db_session.expire_all()
    i1b = db_session.scalar(select(IdsRule).where(IdsRule.sid == i1.sid))
    assert i1b.pattern == "IMPORT-MARKER-ONE-V2"
    assert i1b.name == "Import 1 changed"

    # builtin sids cannot be overwritten via import
    res = client.post(
        IDS_BASE + "/import",
        json={"rules": [{**_ids_payload(name="Hijack builtin", pattern="evil"), "sid": "100001"}], "mode": "upsert"},
        headers=analyst_headers,
    ).json()
    assert res["failed"] == 1 and res["updated"] == 0

    # viewer cannot import
    assert client.post(IDS_BASE + "/import", json={"rules": []}, headers=viewer_headers).status_code == 403

    # > 2000 rules rejected
    too_many = [_ids_payload(name="R" + str(i), pattern="X-MARKER-" + str(i)) for i in range(2001)]
    big = client.post(IDS_BASE + "/import", json={"rules": too_many}, headers=analyst_headers)
    assert big.status_code == 422

    # export
    exp = client.get(IDS_BASE + "/export", params={"source": "custom"}, headers=viewer_headers)
    assert exp.status_code == 200
    data = exp.json()
    assert isinstance(data["items"], list) and len(data["items"]) >= 3
    assert all(it["source"] == "custom" and "pattern" in it for it in data["items"])
    assert any(it["name"] == "Import 1 changed" for it in data["items"])


# ---------------------------------------------------------------------------
# AV signatures
# ---------------------------------------------------------------------------
def test_av_signature_crud_and_auto_id(client, db_session, analyst_headers, viewer_headers):
    assert client.post(AV_BASE, json=_av_payload(), headers=viewer_headers).status_code == 403
    r = client.post(AV_BASE, json=_av_payload(), headers=analyst_headers)
    assert r.status_code == 201, r.text
    sig = r.json()
    sid = int(sig["signature_id"])
    assert sid >= 100000
    assert sig["is_builtin"] is False
    assert sig["source"] == "custom"
    assert sig["confidence"] == 80
    assert sig["case_sensitive"] is False
    assert sig["pattern_encoding"] == "ascii"
    assert sig["alert_type"] == "malware"
    assert sig["version"] == 1

    r2 = client.post(AV_BASE, json=_av_payload(name="AV 2", pattern="SECOND-AV-MARKER"), headers=analyst_headers)
    assert r2.status_code == 201 and int(r2.json()["signature_id"]) > sid

    sid_pk = sig["id"]
    assert client.get(AV_BASE + "/" + str(sid_pk), headers=viewer_headers).status_code == 200
    p = client.patch(AV_BASE + "/" + str(sid_pk), json={"pattern": "UPDATED-AV-MARKER", "severity": "critical"}, headers=analyst_headers)
    assert p.status_code == 200, p.text
    assert p.json()["pattern"] == "UPDATED-AV-MARKER" and p.json()["version"] == 2 and p.json()["severity"] == "critical"
    for protected in ({"signature_id": "999999"}, {"is_builtin": True}, {"source": "builtin"}, {"version": 5}):
        rr = client.patch(AV_BASE + "/" + str(sid_pk), json=protected, headers=analyst_headers)
        assert rr.status_code in (409, 422), (protected, rr.status_code)

    lst = client.get(AV_BASE, params={"source": "custom", "q": "UPDATED-AV-MARKER"}, headers=viewer_headers).json()
    assert any(it["id"] == sid_pk for it in lst["items"])
    assert client.delete(AV_BASE + "/" + str(sid_pk), headers=analyst_headers).status_code == 204
    assert client.get(AV_BASE + "/" + str(sid_pk), headers=viewer_headers).status_code == 404
    assert db_session.scalar(select(AvSignature).where(AvSignature.signature_id == sig["signature_id"])) is None


def test_av_signature_validation(client, analyst_headers):
    good = [
        _av_payload(match_type="hash_md5", pattern="44D88612FEA8A8F36DE82E1278ABB02F"),
        _av_payload(match_type="hash_sha1", pattern="3395856ce81f2b7382dee72602f798b642f14140"),
        _av_payload(match_type="hash_sha256", pattern="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"),
        _av_payload(match_type="byte_pattern", pattern="55 50 58 21", pattern_encoding="hex"),
        _av_payload(match_type="heuristic", pattern="double_extension"),
        _av_payload(match_type="string", pattern="MZ", pattern_encoding="hex"),
    ]
    for body in good:
        r = client.post(AV_BASE, json=body, headers=analyst_headers)
        assert r.status_code == 201, (body, r.status_code, r.text)
    md5_sig = client.get(AV_BASE, params={"q": "44d88612fea8a8f36de82e1278abb02f", "match_type": "hash_md5"}, headers=analyst_headers).json()
    assert md5_sig["total"] >= 1
    assert md5_sig["items"][0]["pattern"] == "44d88612fea8a8f36de82e1278abb02f"  # lower-cased

    bad = [
        {"match_type": "hash_md5", "pattern": "zzzz"},
        {"match_type": "hash_md5", "pattern": "44d88612fea8a8f36de82e1278abb02"},
        {"match_type": "hash_sha1", "pattern": "g" * 40},
        {"match_type": "hash_sha256", "pattern": "a" * 63},
        {"match_type": "heuristic", "pattern": "not_a_heuristic"},
        {"match_type": "byte_pattern", "pattern": "5 0 8"},
        {"match_type": "byte_pattern", "pattern": "zz"},
        {"match_type": "byte_pattern", "pattern": "aa" * 4097},
        {"match_type": "string", "pattern": "x" * 513},
        {"match_type": "string", "pattern": ""},
        {"match_type": "magic_unknown", "pattern": "abc"},
        {"pattern_encoding": "rot13"},
        {"severity": "extreme"},
        {"offset": -1},
        {"min_file_size": 100, "max_file_size": 10},
        {"name": ""},
    ]
    for case in bad:
        body = _av_payload(**case)
        if case.get("match_type") != "string" and "pattern" not in case and "pattern_encoding" not in case and case.get("match_type") not in ("hash_md5", "hash_sha1", "hash_sha256", "heuristic", "byte_pattern"):
            body["pattern"] = "abc"
        r = client.post(AV_BASE, json=body, headers=analyst_headers)
        assert r.status_code == 422, (case, r.status_code, r.text)


def test_builtin_av_signature_immutable(client, analyst_headers, viewer_headers):
    items = client.get(AV_BASE, params={"is_builtin": True, "page_size": 100}, headers=viewer_headers).json()
    assert items["total"] >= 30
    q = client.get(AV_BASE, params={"q": "Mimikatz", "page_size": 50}, headers=viewer_headers).json()
    assert q["total"] >= 1
    families = {it["malware_family"] for it in q["items"]}
    assert any(families)
    match_types = {it["match_type"] for it in items["items"]}
    assert {"string", "byte_pattern", "heuristic"} <= match_types

    rid = items["items"][0]["id"]
    r = client.patch(AV_BASE + "/" + str(rid), json={"pattern": "hacked"}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "builtin_immutable"
    r = client.patch(AV_BASE + "/" + str(rid), json={"enabled": False}, headers=analyst_headers)
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert client.patch(AV_BASE + "/" + str(rid), json={"enabled": True}, headers=analyst_headers).status_code == 200
    assert client.delete(AV_BASE + "/" + str(rid), headers=analyst_headers).status_code == 409


def test_av_signature_import_export(client, analyst_headers, viewer_headers):
    rules = [
        _av_payload(name="AV import 1", pattern="AV-IMPORT-ONE"),
        _av_payload(name="AV import 2", pattern="AV-IMPORT-TWO", match_type="string"),
        _av_payload(name="AV import bad", match_type="hash_md5", pattern="nothex"),
    ]
    dry = client.post(AV_BASE + "/import", json={"rules": rules, "dry_run": True}, headers=analyst_headers).json()
    assert dry["created"] == 2 and dry["failed"] == 1 and dry["dry_run"] is True
    res = client.post(AV_BASE + "/import", json={"rules": rules, "mode": "skip"}, headers=analyst_headers).json()
    assert res["created"] == 2 and res["failed"] == 1
    sigs = client.get(AV_BASE, params={"q": "AV import 1"}, headers=viewer_headers).json()["items"]
    assert sigs
    sid = sigs[0]["signature_id"]
    upd = client.post(AV_BASE + "/import", json={"rules": [{**_av_payload(name="AV import 1 v2", pattern="AV-IMPORT-ONE-V2"), "signature_id": sid}], "mode": "upsert"}, headers=analyst_headers).json()
    assert upd["updated"] == 1
    assert client.get(AV_BASE, params={"q": "AV-IMPORT-ONE-V2"}, headers=viewer_headers).json()["total"] == 1

    exp = client.get(AV_BASE + "/export", params={"source": "custom"}, headers=viewer_headers)
    assert exp.status_code == 200
    names = [it["name"] for it in exp.json()["items"]]
    assert "AV import 1 v2" in names


# ---------------------------------------------------------------------------
# engines & summary
# ---------------------------------------------------------------------------
def test_engines_and_summary(client, users, analyst_headers, viewer_headers, admin_headers, db_session):
    r = client.get("/api/v1/detection/engines", headers=viewer_headers)
    assert r.status_code == 200
    engines = r.json()["items"]
    names = [e["name"] for e in engines]
    assert set(names) == {"ids", "av", "app", "behavior", "anomaly", "intel", "sandbox"}
    ids = next(e for e in engines if e["name"] == "ids")
    av = next(e for e in engines if e["name"] == "av")
    app = next(e for e in engines if e["name"] == "app")
    assert ids["enabled"] is True and ids["status"] == "ready" and ids["rules_count"] >= 60
    assert av["enabled"] is True and av["status"] == "ready" and av["rules_count"] >= 30
    assert app["enabled"] is True and app["status"] == "ready" and app["rules_count"] >= 93
    assert all(e["status"] in ("ready", "degraded", "disabled") for e in engines)

    # only ids/av/app signature engines can be toggled
    r = client.patch("/api/v1/detection/engines/behavior", json={"enabled": False}, headers=analyst_headers)
    assert r.status_code == 422, r.text
    r = client.patch("/api/v1/detection/engines/unknown", json={"enabled": False}, headers=analyst_headers)
    assert r.status_code == 404
    r = client.patch("/api/v1/detection/engines/av", json={"enabled": False}, headers=viewer_headers)
    assert r.status_code == 403
    r = client.patch("/api/v1/detection/engines/av", json={"enabled": False}, headers=analyst_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["enabled"] is False and body["status"] == "disabled"
    # other engines untouched
    engines2 = client.get("/api/v1/detection/engines", headers=viewer_headers).json()["items"]
    assert next(e for e in engines2 if e["name"] == "ids")["enabled"] is True
    assert client.patch("/api/v1/detection/engines/av", json={"enabled": True}, headers=analyst_headers).status_code == 200
    # invalid body rejected
    assert client.patch("/api/v1/detection/engines/av", json={"enabled": "yes"}, headers=analyst_headers).status_code == 422
    assert client.patch("/api/v1/detection/engines/av", json={"enabled": True, "foo": 1}, headers=analyst_headers).status_code == 422

    s = client.get("/api/v1/detection/summary", headers=viewer_headers)
    assert s.status_code == 200
    sb = s.json()
    assert sb["ids_rules"]["total"] >= 60 and sb["ids_rules"]["builtin"] >= 60
    assert sb["av_signatures"]["total"] >= 30 and sb["av_signatures"]["builtin"] >= 30
    assert sb["app_signatures"]["total"] == 93 and sb["app_signatures"]["builtin"] == 93
    assert isinstance(sb["engines"], list) and len(sb["engines"]) == 7
    files = sb["files"]
    for k in ("total", "scanned", "malicious", "suspicious", "clean", "unknown", "unscanned"):
        assert k in files and isinstance(files[k], int)
    assert sb["signature_version"]["ids"].endswith("-builtin")
    assert sb["signature_version"]["av"].endswith("-builtin")
    assert sb["signature_version"]["app"] == "1.0.0-builtin"
    assert "last_scan_at" in sb
