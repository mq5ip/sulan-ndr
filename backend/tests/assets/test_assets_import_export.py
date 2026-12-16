"""Assets bulk import/export, template, classification and error reporting."""
from __future__ import annotations

import csv
import io
import json

from app.models.asset import Asset

API = "/api/v1/assets"

CSV_CONTENT = """ip,mac,hostname,os_guess,device_type,vendor,model,importance,owner,department,group_name,tags,is_internal,notes
10.10.0.1,00:11:22:33:44:55,web-01,Linux 5.x,server,Dell,R750,high,张三,运维部,生产区,web|critical,true,门户
192.168.5.5,,pc-01,Windows 11,workstation,Lenovo,T14,low,李四,财务部,办公区,finance,,财务终端
8.8.8.8,,dns.google,,unknown,Google,,medium,,,外部,dns,,外部 DNS
10.10.0.2,,bad-device,,toaster,,,,,,,,,
not-an-ip,,bad-ip,,,,,,,,,,,
203.0.113.50,,edge-fw,FortiOS,security_device,Fortinet,60F,critical,王五,安全部,边界,firewall,false,
"""

HEADER = ["ip", "mac", "hostname", "os_guess", "device_type", "vendor", "model", "importance",
          "owner", "department", "group_name", "tags", "is_internal", "notes"]


def _import(client, headers, content, fmt="csv", mode="skip", dry_run=False):
    return client.post(f"{API}/import", json={"format": fmt, "content": content, "mode": mode,
                                              "dry_run": dry_run}, headers=headers)


def test_import_csv_classifies_internal_external_and_reports_errors(client, analyst_headers, db_session):
    r = _import(client, analyst_headers, CSV_CONTENT)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is False
    assert body["created"] == 4
    assert body["failed"] == 2
    assert body["skipped"] == 0 and body["updated"] == 0
    assert body["total"] == 6
    errs = {e["line"]: e["message"] for e in body["errors"]}
    assert set(errs) == {5, 6}  # header is line 1
    assert "device_type" in errs[5]
    assert "ip" in errs[6]

    assets = {a.ip: a for a in db_session.query(Asset).all()}
    assert set(assets) == {"10.10.0.1", "192.168.5.5", "8.8.8.8", "203.0.113.50"}
    assert assets["10.10.0.1"].is_internal is True
    assert assets["10.10.0.1"].tags == ["web", "critical"]
    assert assets["10.10.0.1"].status == "confirmed"
    assert assets["10.10.0.1"].discovery_sources == ["import"]
    assert assets["10.10.0.1"].mac == "00:11:22:33:44:55"
    assert assets["192.168.5.5"].is_internal is True   # inferred (empty cell)
    assert assets["8.8.8.8"].is_internal is False      # inferred external
    assert assets["203.0.113.50"].is_internal is False  # explicit false
    assert assets["203.0.113.50"].device_type == "security_device"

    # exported CSV round-trips the classification and full columns
    r = client.get(f"{API}/export", params={"format": "csv", "sort": "ip"}, headers=analyst_headers)
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["x-export-rows"] == "4"
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert len(rows) == 4
    assert list(rows[0].keys()) == HEADER
    by_ip = {row["ip"]: row for row in rows}
    assert by_ip["10.10.0.1"]["is_internal"] == "true"
    assert by_ip["10.10.0.1"]["tags"] == "web|critical"
    assert by_ip["8.8.8.8"]["is_internal"] == "false"

    # filters apply to export
    r = client.get(f"{API}/export", params={"format": "csv", "is_internal": "false"}, headers=analyst_headers)
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert {row["ip"] for row in rows} == {"8.8.8.8", "203.0.113.50"}

    # JSON export includes every field
    r = client.get(f"{API}/export", params={"format": "json", "q": "web-01"}, headers=analyst_headers)
    assert r.status_code == 200
    assert "application/json" in r.headers["content-type"]
    data = r.json()
    assert len(data) == 1 and data[0]["ip"] == "10.10.0.1"
    for key in ("risk_score", "risk_level", "is_internal", "alert_count", "services", "first_seen"):
        assert key in data[0]


def test_import_dry_run_does_not_persist(client, analyst_headers, db_session):
    r = _import(client, analyst_headers, CSV_CONTENT, dry_run=True)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["dry_run"] is True
    assert body["created"] == 4 and body["failed"] == 2
    assert db_session.query(Asset).count() == 0

    # after a real import, dry-run with upsert reports updated/skipped without changes
    assert _import(client, analyst_headers, CSV_CONTENT).status_code == 200
    r = _import(client, analyst_headers, CSV_CONTENT, mode="upsert", dry_run=True)
    body = r.json()
    assert body["created"] == 0 and body["updated"] == 4 and body["failed"] == 2
    db_session.expire_all()
    assert db_session.query(Asset).filter_by(ip="10.10.0.1").one().hostname == "web-01"


def test_import_skip_and_upsert_modes(client, analyst_headers, db_session):
    csv1 = "ip,hostname,importance,owner,tags\n10.0.1.1,old-host,low,张三,a|b\n10.0.1.2,srv,medium,,\n"
    r = _import(client, analyst_headers, csv1)
    assert r.json()["created"] == 2

    csv2 = "ip,hostname,importance,owner,tags\n10.0.1.1,new-host,high,,c\n10.0.1.3,third,,,\n"
    # skip mode: existing row untouched, new row created
    r = _import(client, analyst_headers, csv2, mode="skip")
    body = r.json()
    assert body["created"] == 1 and body["skipped"] == 1 and body["updated"] == 0
    db_session.expire_all()
    a1 = db_session.query(Asset).filter_by(ip="10.0.1.1").one()
    assert a1.hostname == "old-host" and a1.importance == "low" and a1.tags == ["a", "b"]

    # upsert mode: only non-empty fields are applied
    r = _import(client, analyst_headers, csv2, mode="upsert")
    body = r.json()
    assert body["updated"] == 2 and body["created"] == 0  # both rows already exist after the skip-mode import
    db_session.expire_all()
    a1 = db_session.query(Asset).filter_by(ip="10.0.1.1").one()
    assert a1.hostname == "new-host"
    assert a1.importance == "high"
    assert a1.tags == ["c"]
    assert a1.owner == "张三"  # empty cell did not clear existing owner
    assert "import" in a1.discovery_sources


def test_import_json_and_duplicate_ip_within_file(client, analyst_headers, db_session):
    records = [
        {"ip": "10.2.0.1", "hostname": "json-host", "tags": ["x", "y"], "is_internal": False,
         "device_type": "iot", "importance": "critical"},
        {"ip": "10.2.0.2", "hostname": "i2"},
        {"ip": "10.2.0.1", "hostname": "dup"},
        {"hostname": "missing-ip"},
        {"ip": "bogus"},
    ]
    r = _import(client, analyst_headers, json.dumps(records), fmt="json")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["created"] == 2 and body["skipped"] == 1 and body["failed"] == 2
    lines = [e["line"] for e in body["errors"]]
    assert lines == [4, 5]
    a = db_session.query(Asset).filter_by(ip="10.2.0.1").one()
    assert a.is_internal is False
    assert a.tags == ["x", "y"] and a.device_type == "iot"

    # invalid JSON / missing header / RBAC / payload limit
    assert _import(client, analyst_headers, "{not json", fmt="json").status_code == 422
    assert _import(client, analyst_headers, "hostname\nfoo\n").status_code == 422
    assert _import(client, analyst_headers, "[]", fmt="json").json()["created"] == 0
    assert _import(client, analyst_headers, "").status_code == 422
    r = client.post(f"{API}/import", json={"format": "csv", "content": "ip\n10.0.0.9\n"},
                    headers={"Authorization": "Bearer invalid"})
    assert r.status_code == 401


def test_import_too_large_and_template(client, analyst_headers, viewer_headers):
    big = "ip,hostname\n" + ("10.0.0.1,host\n" * 200000)
    r = _import(client, analyst_headers, big)
    assert r.status_code == 413, r.text
    err = r.json()["error"]
    assert err["code"] == "PAYLOAD_TOO_LARGE"

    r = client.get(f"{API}/import/template", headers=viewer_headers)
    assert r.status_code == 200
    assert "text/csv" in r.headers["content-type"]
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0] == HEADER
    assert len(rows) == 2 and rows[1][0] == "192.168.10.20"
    # the template itself imports cleanly in dry-run
    r = _import(client, analyst_headers, r.text, dry_run=True)
    assert r.json()["failed"] == 0 and r.json()["created"] == 1


def test_export_rows_and_audit(client, analyst_headers, admin_headers, viewer_headers, db_session):
    assert _import(client, analyst_headers, "ip,hostname\n10.3.0.1,h1\n10.3.0.2,h2\n").json()["created"] == 2
    r = client.get(f"{API}/export", params={"format": "json", "q": "h1"}, headers=viewer_headers)
    assert r.status_code == 200 and len(r.json()) == 1

    from app.models.auth import AuditLog
    actions = [row.action for row in db_session.query(AuditLog).all()]
    assert "asset.import" in actions
    assert "asset.export" in actions
    assert "asset.export" in [row.action for row in db_session.query(AuditLog).all()]

    # invalid format is a 422
    assert client.get(f"{API}/export", params={"format": "xml"}, headers=viewer_headers).status_code == 422
    # viewer has no import permission
    r = _import(client, viewer_headers, "ip\n10.3.0.9\n")
    assert r.status_code == 403
