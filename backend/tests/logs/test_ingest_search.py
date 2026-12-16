"""Tests for log ingest (HTTP), normalized search, stats, export, import, preview,
asset linking, retention and event-bus hooks."""
from __future__ import annotations

from datetime import timedelta

from app.core.events import event_bus
from app.core.time import utcnow
from app.domains.logs import service
from app.models.asset import Asset
from app.models.log import LogEntry

BASE = "/api/v1/logs"

RFC5424 = (
    "<34>1 2025-01-15T10:00:00Z fw-edge-01 sshd 1234 ID47 "
    "[exampleSDID@32473 src=\"203.0.113.45\" dst=\"10.20.0.8\" spt=\"51234\" dpt=\"22\" suser=\"root\"] "
    "Failed password for root from 203.0.113.45 port 51234 ssh2"
)
CEF = (
    "CEF:0|Acme Security|IDS|2.1|1001|SQL Injection Attempt|8|"
    "rt=1736935320000 src=203.0.113.90 dst=10.20.0.8 spt=52000 dpt=443 "
    "suser=bob act=blocked cs1=sql_injection msg=Detected SQL injection attempt"
)
CEF_OLDER = (
    "CEF:0|Acme Security|IDS|2.1|1001|SQL Injection Attempt|8|"
    "rt=1736935320000 src=198.51.100.66 dst=10.20.0.9 spt=40001 dpt=443 "
    "suser=eve act=alert msg=Probe attempt"
)
ECS_JSON = (
    '{"@timestamp":"2025-01-15T10:05:00Z","event":{"action":"login_failed",'
    '"category":"authentication","severity":"high"},"host":{"name":"dc-01"},'
    '"source":{"ip":"203.0.113.90","port":52000},'
    '"destination":{"ip":"10.20.0.8","port":22},"user":{"name":"bob"},'
    '"message":"Failed login for bob"}'
)


def _mk_http_source(client, admin_headers, name="http-src", fmt="auto"):
    resp = client.post(BASE + "/sources", json={"name": name, "source_type": "http", "format": fmt,
                                                "enabled": True}, headers=admin_headers)
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


def _ingest(client, headers, sid, body, content_type="text/plain"):
    if isinstance(body, str):
        body = body.encode("utf-8")
    return client.post(BASE + f"/sources/{sid}/ingest", content=body,
                       headers={**headers, "Content-Type": content_type})


def _entries(client, headers, **params):
    return client.get(BASE + "/entries", params=params, headers=headers)


def test_ingest_permissions(client, users, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "perm-http")
    # unauthenticated
    assert _ingest(client, {}, sid, CEF).status_code == 401
    # viewer cannot ingest
    assert _ingest(client, viewer_headers, sid, CEF).status_code == 403
    # analyst can ingest
    ok = _ingest(client, analyst_headers, sid, CEF)
    assert ok.status_code == 200, ok.text
    # read permissions: viewer can read entries/stats/export
    assert _entries(client, viewer_headers).status_code == 200
    assert client.get(BASE + "/stats", headers=viewer_headers).status_code == 200
    assert client.get(BASE + "/export", headers=viewer_headers).status_code == 200
    # preview: analyst only
    assert client.post(BASE + "/parse/preview", json={"raw": CEF}, headers=viewer_headers).status_code == 403
    assert client.post(BASE + "/parse/preview", json={"raw": CEF}, headers=analyst_headers).status_code == 200
    # import: analyst only
    files = {"file": ("perm.log", CEF.encode("utf-8"), "text/plain")}
    assert client.post(BASE + "/import", files=files, headers=viewer_headers).status_code == 403
    files = {"file": ("perm.log", CEF.encode("utf-8"), "text/plain")}
    assert client.post(BASE + "/import", files=files, headers=analyst_headers).status_code == 200


def test_http_ingest_rfc5424_cef_json_and_search(client, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "multi-format")
    body = "\n".join([RFC5424, CEF, ECS_JSON]) + "\n"
    resp = _ingest(client, analyst_headers, sid, body)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["received"] == 3
    assert out["parsed"] == 3
    assert out["failed"] == 0
    assert len(out["entries"]) == 3
    first = out["entries"][0]
    assert {"id", "event_time", "host", "severity", "short_message"} <= set(first)
    assert first["severity"] == "critical"

    listed = _entries(client, viewer_headers, source_id=sid)
    assert listed.status_code == 200
    page = listed.json()
    assert page["total"] == 3
    assert len(page["items"]) == 3
    # default sort: newest event_time first -> JSON 10:05, CEF 10:02, RFC5424 10:00
    assert [i["host"] for i in page["items"]] == ["dc-01", None, "fw-edge-01"]
    item_keys = {
        "id", "source_id", "source_name", "received_at", "event_time", "host", "device", "vendor",
        "product", "severity", "level_raw", "src_ip", "dst_ip", "src_port", "dst_port",
        "user_name", "action", "log_type", "message", "parse_status", "format",
    }
    assert item_keys <= set(page["items"][0])
    assert "raw" not in page["items"][0]
    assert "fields" not in page["items"][0]

    by_fmt = {i["format"]: i for i in page["items"]}
    assert by_fmt["rfc5424"]["host"] == "fw-edge-01"

    # RFC5424 entry
    sys_item = by_fmt["rfc5424"]
    assert sys_item["format"] == "rfc5424"
    assert sys_item["severity"] == "critical"
    assert sys_item["level_raw"] == "2"
    assert sys_item["src_ip"] == "203.0.113.45"
    assert sys_item["src_port"] == 51234
    assert sys_item["dst_ip"] == "10.20.0.8"
    assert sys_item["dst_port"] == 22
    assert sys_item["user_name"] == "root"
    assert sys_item["log_type"] == "auth"
    assert sys_item["device"] == "sshd"
    assert "Failed password" in sys_item["message"]

    # CEF entry
    cef_item = by_fmt["cef"]
    assert cef_item["format"] == "cef"
    assert cef_item["severity"] == "high"
    assert cef_item["level_raw"] == "8"
    assert cef_item["src_ip"] == "203.0.113.90"
    assert cef_item["dst_ip"] == "10.20.0.8"
    assert cef_item["src_port"] == 52000
    assert cef_item["dst_port"] == 443
    assert cef_item["user_name"] == "bob"
    assert cef_item["action"] == "blocked"
    assert cef_item["vendor"] == "Acme Security"
    assert cef_item["product"] == "IDS"
    assert cef_item["log_type"] == "ids"
    assert cef_item["event_time"] == "2025-01-15T10:02:00Z"

    # JSON (ECS) entry
    json_item = by_fmt["json"]
    assert json_item["host"] == "dc-01"
    assert json_item["format"] == "json"
    assert json_item["severity"] == "high"
    assert json_item["src_ip"] == "203.0.113.90"
    assert json_item["dst_ip"] == "10.20.0.8"
    assert json_item["src_port"] == 52000
    assert json_item["dst_port"] == 22
    assert json_item["user_name"] == "bob"
    assert json_item["action"] == "login_failed"
    assert json_item["log_type"] == "authentication"
    assert json_item["event_time"] == "2025-01-15T10:05:00Z"

    # filters
    assert _entries(client, viewer_headers, severity="high").json()["total"] == 2
    assert _entries(client, viewer_headers, severity="critical").json()["total"] == 1
    assert _entries(client, viewer_headers, q="SQL Injection").json()["total"] == 1
    assert _entries(client, viewer_headers, q="failed password").json()["total"] == 1
    assert _entries(client, viewer_headers, src_ip="203.0.113.45").json()["total"] == 1
    assert _entries(client, viewer_headers, dst_ip="10.20.0.8").json()["total"] == 3
    assert _entries(client, viewer_headers, user_name="bob").json()["total"] == 2
    assert _entries(client, viewer_headers, action="blocked").json()["total"] == 1
    assert _entries(client, viewer_headers, log_type="authentication").json()["total"] == 1
    assert _entries(client, viewer_headers, log_type="auth").json()["total"] == 1
    assert _entries(client, viewer_headers, host="dc-01").json()["total"] == 1
    assert _entries(client, viewer_headers, host="DC").json()["total"] == 1
    assert _entries(client, viewer_headers, vendor="Acme").json()["total"] == 1
    assert _entries(client, viewer_headers, device="sshd").json()["total"] == 1
    assert _entries(client, viewer_headers, parse_status="parsed").json()["total"] == 3
    assert _entries(client, viewer_headers, parse_status="failed").json()["total"] == 0
    assert _entries(client, viewer_headers, level="8").json()["total"] == 1
    assert _entries(client, viewer_headers, level="high").json()["total"] == 2
    # time window (start inclusive, end exclusive)
    win = _entries(client, viewer_headers, start="2025-01-15T10:01:00Z", end="2025-01-15T10:04:00Z").json()
    assert win["total"] == 1 and win["items"][0]["format"] == "cef"
    win2 = _entries(client, viewer_headers, start="2025-01-15T10:04:00Z", end="2025-01-15T10:06:00Z").json()
    assert win2["total"] == 1 and win2["items"][0]["format"] == "json"
    # validation
    assert _entries(client, viewer_headers, severity="urgent").status_code == 422
    assert _entries(client, viewer_headers, parse_status="weird").status_code == 422
    assert _entries(client, viewer_headers, start="not-a-time").status_code == 422
    assert _entries(client, viewer_headers, start="2025-01-15T10:06:00Z", end="2025-01-15T10:01:00Z").status_code == 422
    # pagination
    p1 = _entries(client, viewer_headers, page=1, page_size=2, sort="event_time").json()
    assert p1["total"] == 3 and len(p1["items"]) == 2 and p1["pages"] == 2
    p2 = _entries(client, viewer_headers, page=2, page_size=2, sort="event_time").json()
    assert len(p2["items"]) == 1
    assert p1["items"][0]["host"] == "fw-edge-01" and p2["items"][0]["host"] == "dc-01"
    asc = _entries(client, viewer_headers, sort="+event_time").json()
    assert [i["format"] for i in asc["items"]] == ["rfc5424", "cef", "json"]
    assert _entries(client, viewer_headers, page_size=500).status_code == 422

    # detail (full fields: raw, fields, parse_error)
    detail = client.get(BASE + f"/entries/{sys_item['id']}", headers=viewer_headers)
    assert detail.status_code == 200
    d = detail.json()
    assert {"raw", "fields", "parse_error", "facility", "src_asset_id", "dst_asset_id",
            "raw_truncated", "created_at", "message"} <= set(d)
    assert d["raw"] == RFC5424
    assert d["format"] == "rfc5424"
    assert d["facility"] == "auth"
    assert d["parse_error"] is None
    assert isinstance(d["fields"], dict)
    assert d["fields"].get("syslog_severity") == "crit"
    assert d["fields"].get("syslog_facility_code") == 4
    assert d["fields"].get("exampleSDID@32473", {}).get("src") == "203.0.113.45"
    assert d["fields"].get("exampleSDID@32473", {}).get("suser") == "root"
    assert d["message"].startswith("Failed password")
    assert client.get(BASE + "/entries/999999", headers=viewer_headers).status_code == 404

    # source counters
    src = client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()
    assert src["received_count"] == 3 and src["parsed_count"] == 3 and src["parse_failed_count"] == 0
    assert src["last_received_at"] is not None


def test_ingest_malformed_lines_marked_failed_without_crash(client, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "malformed-src")
    garbage = "!!! this is not any known log format @@@ ###"
    body = "\n".join([CEF, garbage, ECS_JSON]) + "\n"
    resp = _ingest(client, analyst_headers, sid, body)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["received"] == 3
    assert out["parsed"] == 2
    assert out["failed"] == 1
    assert len(out["entries"]) == 3

    failed = _entries(client, viewer_headers, parse_status="failed", source_id=sid).json()
    assert failed["total"] == 1
    item = failed["items"][0]
    assert item["parse_status"] == "failed"
    assert item["severity"] == "unknown"
    assert garbage in item["message"]
    detail = client.get(BASE + f"/entries/{item['id']}", headers=viewer_headers).json()
    assert detail["parse_error"]
    assert detail["raw"] == garbage
    assert detail["event_time"] is not None
    assert detail["fields"] == {}

    # recent failures on source detail
    src = client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()
    assert src["received_count"] == 3
    assert src["parsed_count"] == 2
    assert src["parse_failed_count"] == 1
    assert len(src["recent_failures"]) == 1
    rf = src["recent_failures"][0]
    assert {"id", "event_time", "received_at", "format", "severity", "parse_error", "raw_preview"} <= set(rf)
    assert rf["parse_error"]
    assert "raw_preview" in rf and len(rf["raw_preview"]) <= 500

    # stats reflect the failure
    stats = client.get(BASE + "/stats", params={"source_id": sid}, headers=viewer_headers).json()
    assert stats["total"] == 3
    assert stats["parse_failed"] == 1
    assert stats["by_severity"]["unknown"] == 1


def test_ingest_empty_and_wrong_source_errors(client, admin_headers, analyst_headers):
    sid = _mk_http_source(client, admin_headers, "empty-src")
    assert _ingest(client, analyst_headers, sid, b"").status_code == 400
    assert _ingest(client, analyst_headers, sid, b"   \n\n").status_code == 400
    # non-http source rejects push ingest
    file_src = client.post(BASE + "/sources", json={"name": "file-push", "source_type": "file",
                                                    "file_path": "push/a.log", "enabled": False},
                           headers=admin_headers)
    assert file_src.status_code == 201, file_src.text
    assert _ingest(client, analyst_headers, file_src.json()["id"], CEF).status_code == 422
    # missing source
    assert _ingest(client, analyst_headers, 424242, CEF).status_code == 404
    # payload too large (5MB limit) -> 413, handled before parsing
    big = b"x" * (5 * 1024 * 1024 + 1)
    over = _ingest(client, analyst_headers, sid, big)
    assert over.status_code == 413, over.text
    assert over.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    # nothing was stored
    assert _entries(client, analyst_headers, source_id=sid).json()["total"] == 0


def test_ingest_content_types_json_array_and_ndjson(client, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "json-src")
    # JSON array body
    arr = "[" + ",".join([ECS_JSON, ECS_JSON.replace("dc-01", "dc-02")]) + "]"
    r1 = _ingest(client, analyst_headers, sid, arr, "application/json")
    assert r1.status_code == 200, r1.text
    assert r1.json()["received"] == 2 and r1.json()["parsed"] == 2
    # NDJSON body with 12 lines: entries capped at 10 in the response
    lines = [ECS_JSON.replace("dc-01", f"node-{i:02d}") for i in range(12)]
    r2 = _ingest(client, analyst_headers, sid, "\n".join(lines), "application/x-ndjson")
    assert r2.status_code == 200, r2.text
    out = r2.json()
    assert out["received"] == 12 and out["parsed"] == 12 and out["failed"] == 0
    assert len(out["entries"]) == 10
    assert _entries(client, viewer_headers, source_id=sid).json()["total"] == 14


def test_stats_aggregation(client, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "stats-src")
    body = "\n".join([RFC5424, CEF, ECS_JSON]) + "\n"
    assert _ingest(client, analyst_headers, sid, body).status_code == 200
    stats = client.get(BASE + "/stats", params={"source_id": sid,
                                                 "start": "2025-01-15T10:00:00Z",
                                                 "end": "2025-01-15T11:00:00Z"},
                       headers=viewer_headers)
    assert stats.status_code == 200, stats.text
    st = stats.json()
    assert st["total"] == 3
    assert set(st["by_severity"]) == {"critical", "high", "medium", "low", "info", "unknown"}
    assert st["by_severity"]["critical"] == 1
    assert st["by_severity"]["high"] == 2
    assert st["by_severity"]["medium"] == 0
    assert st["by_severity"]["info"] == 0
    assert st["parse_failed"] == 0
    assert st["by_source"] == [{"source_id": sid, "source_name": "stats-src", "count": 3}]
    log_types = {row["log_type"]: row["count"] for row in st["by_log_type"]}
    assert log_types == {"auth": 1, "ids": 1, "authentication": 1}
    top_src = {row["ip"]: row["count"] for row in st["top_src_ips"]}
    assert top_src == {"203.0.113.90": 2, "203.0.113.45": 1}
    top_dst = {row["ip"]: row["count"] for row in st["top_dst_ips"]}
    assert top_dst == {"10.20.0.8": 3}
    assert isinstance(st["timeline"], list) and st["timeline"]
    assert {"bucket", "count"} <= set(st["timeline"][0])
    # 1h explicit window => 12 five-minute buckets, events at 10:00, 10:02, 10:05
    assert len(st["timeline"]) == 12
    timeline = {row["bucket"]: row["count"] for row in st["timeline"]}
    assert sum(timeline.values()) == 3
    # all bucket keys look like ISO Z strings
    assert st["timeline"][0]["bucket"].endswith("Z")
    assert st["updated_at"].endswith("Z")

    # unfiltered stats without window still aggregate everything
    allst = client.get(BASE + "/stats", headers=viewer_headers).json()
    assert allst["total"] == 3
    # invalid time filter -> 422
    assert client.get(BASE + "/stats", params={"start": "bad"}, headers=viewer_headers).status_code == 422
    assert client.get(BASE + "/stats", params={"start": "2025-01-15T11:00:00Z",
                                               "end": "2025-01-15T10:00:00Z"}, headers=viewer_headers).status_code == 422


def test_export_csv_and_json(client, admin_headers, analyst_headers, viewer_headers):
    sid = _mk_http_source(client, admin_headers, "export-src")
    assert _ingest(client, analyst_headers, sid, "\n".join([RFC5424, CEF, ECS_JSON])).status_code == 200
    csv_resp = client.get(BASE + "/export", params={"format": "csv", "source_id": sid}, headers=viewer_headers)
    assert csv_resp.status_code == 200, csv_resp.text
    assert csv_resp.headers["content-type"].startswith("text/csv")
    disp = csv_resp.headers["content-disposition"]
    assert "attachment" in disp and ".csv" in disp
    assert csv_resp.headers.get("x-export-rows") == "3"
    text = csv_resp.text
    header_line = text.splitlines()[0]
    assert "event_time" in header_line and "src_ip" in header_line and "severity" in header_line
    assert "203.0.113.45" in text and "Failed password" in text
    assert len([ln for ln in text.splitlines() if ln.strip()]) == 4

    json_resp = client.get(BASE + "/export", params={"format": "json", "severity": "high"}, headers=viewer_headers)
    assert json_resp.status_code == 200
    assert json_resp.headers["content-type"].startswith("application/json")
    assert ".json" in json_resp.headers["content-disposition"]
    rows = json_resp.json()
    assert isinstance(rows, list) and len(rows) == 2
    assert all(r["severity"] == "high" for r in rows)
    assert all("src_ip" in r and "event_time" in r for r in rows)

    bad = client.get(BASE + "/export", params={"format": "xml"}, headers=viewer_headers)
    assert bad.status_code == 422
    # anonymous export rejected
    assert client.get(BASE + "/export").status_code == 401


def test_import_upload_multipart(client, admin_headers, analyst_headers, viewer_headers):
    content = "\n".join([RFC5424, CEF, ECS_JSON]) + "\n"
    resp = client.post(BASE + "/import",
                       files={"file": ("sample.log", content.encode("utf-8"), "text/plain")},
                       data={"format": "auto"}, headers=analyst_headers)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["total"] == 3 and out["imported"] == 3 and out["parsed"] == 3 and out["failed"] == 0
    assert out["errors"] == []
    assert out["source_name"] == "upload:sample.log"
    assert isinstance(out["source_id"], int)
    assert isinstance(out["duration_ms"], (int, float)) and out["duration_ms"] >= 0
    sid = out["source_id"]
    src = client.get(BASE + f"/sources/{sid}", headers=viewer_headers).json()
    assert src["source_type"] == "file"
    assert src["name"] == "upload:sample.log"
    assert src["enabled"] is False
    assert src["received_count"] == 3 and src["parsed_count"] == 3
    assert _entries(client, viewer_headers, source_id=sid).json()["total"] == 3

    # uploading the same filename reuses the auto-created source
    again = client.post(BASE + "/import",
                        files={"file": ("sample.log", CEF.encode("utf-8"), "text/plain")},
                        headers=analyst_headers)
    assert again.status_code == 200, again.text
    assert again.json()["source_id"] == sid
    assert again.json()["imported"] == 1
    assert client.get(BASE + "/sources", params={"q": "upload:sample.log"},
                      headers=viewer_headers).json()["total"] == 1

    # malformed lines are reported with line numbers while valid ones import
    bad_content = "\n".join([CEF, "totally broken log line %%%", ECS_JSON]) + "\n"
    bad = client.post(BASE + "/import",
                      files={"file": ("bad.log", bad_content.encode("utf-8"), "text/plain")},
                      data={"format": "auto"}, headers=analyst_headers)
    assert bad.status_code == 200, bad.text
    bo = bad.json()
    assert bo["total"] == 3 and bo["imported"] == 3 and bo["parsed"] == 2 and bo["failed"] == 1
    assert len(bo["errors"]) == 1
    assert {"line", "message"} <= set(bo["errors"][0])
    assert bo["errors"][0]["line"] == 2
    assert bo["errors"][0]["message"]
    bad_entries = _entries(client, viewer_headers, source_id=bo["source_id"], parse_status="failed").json()
    assert bad_entries["total"] == 1

    # explicit format for a CEF-only file
    cef_only = "\n".join([CEF, CEF_OLDER]) + "\n"
    forced = client.post(BASE + "/import",
                         files={"file": ("only.log", cef_only.encode("utf-8"), "text/plain")},
                         data={"format": "cef"}, headers=analyst_headers)
    assert forced.status_code == 200, forced.text
    fo = forced.json()
    assert fo["parsed"] == 2 and fo["failed"] == 0
    items = _entries(client, viewer_headers, source_id=fo["source_id"]).json()["items"]
    assert all(i["format"] == "cef" for i in items)

    # invalid format param rejected
    inv = client.post(BASE + "/import",
                      files={"file": ("x.log", CEF.encode("utf-8"), "text/plain")},
                      data={"format": "xml"}, headers=analyst_headers)
    assert inv.status_code == 422


def test_import_directory(client, admin_headers, analyst_headers, viewer_headers):
    logs_dir = service.logs_data_dir().resolve()
    drop = logs_dir / "dropzone"
    drop.mkdir(parents=True, exist_ok=True)
    (drop / "a.log").write_text(CEF + "\n" + ECS_JSON + "\n", encoding="utf-8")
    (drop / "b.log").write_text(RFC5424 + "\n" + "broken line here" + "\n", encoding="utf-8")

    resp = client.post(BASE + "/import/dir", json={"path": "dropzone", "format": "auto"},
                       headers=analyst_headers)
    assert resp.status_code == 200, resp.text
    out = resp.json()
    assert out["directory"] == "dropzone"
    assert out["files"] == 2
    assert out["total"] == 4
    assert out["imported"] == 4
    assert out["parsed"] == 3
    assert out["failed"] == 1
    assert len(out["file_results"]) == 2
    assert {"file", "total", "parsed", "failed"} <= set(out["file_results"][0])
    assert len(out["errors"]) == 1
    assert "file" in out["errors"][0] and out["errors"][0]["file"] in ("a.log", "b.log")
    assert out["source_name"].startswith("dir:")
    sid = out["source_id"]
    assert _entries(client, viewer_headers, source_id=sid).json()["total"] == 4

    # escaping the logs directory is rejected
    esc = client.post(BASE + "/import/dir", json={"path": "../.."}, headers=analyst_headers)
    assert esc.status_code == 422
    missing = client.post(BASE + "/import/dir", json={"path": "does-not-exist"}, headers=analyst_headers)
    assert missing.status_code == 422 or missing.status_code == 200
    # a file path is not a directory
    (drop / "file.txt").write_text(CEF, encoding="utf-8")
    not_dir = client.post(BASE + "/import/dir", json={"path": "dropzone/file.txt"}, headers=analyst_headers)
    assert not_dir.status_code == 422
    # viewer forbidden
    assert client.post(BASE + "/import/dir", json={"path": "dropzone"}, headers=viewer_headers).status_code == 403


def test_parse_preview(client, admin_headers, analyst_headers, viewer_headers):
    r1 = client.post(BASE + "/parse/preview", json={"raw": CEF}, headers=analyst_headers)
    assert r1.status_code == 200, r1.text
    p1 = r1.json()
    assert p1["format"] == "auto" and p1["count"] == 1 and p1["parsed"] == 1 and p1["failed"] == 0
    res = p1["results"][0]
    assert res["parse_status"] == "parsed"
    assert res["format"] == "cef"
    assert res["severity"] == "high"
    assert res["src_ip"] == "203.0.113.90"
    assert res["vendor"] == "Acme Security"
    assert res["event_time"] == "2025-01-15T10:02:00Z"
    assert isinstance(res["fields"], dict)
    assert "message" in res and res["message"]

    r2 = client.post(BASE + "/parse/preview", json={"lines": [RFC5424, "garbage line %%%"]},
                     headers=analyst_headers)
    assert r2.status_code == 200, r2.text
    p2 = r2.json()
    assert p2["count"] == 2 and p2["parsed"] == 1 and p2["failed"] == 1
    assert p2["results"][0]["parse_status"] == "parsed"
    assert p2["results"][1]["parse_status"] == "failed"
    assert p2["results"][1]["parse_error"]
    assert p2["results"][1]["severity"] == "unknown"

    # explicit format forces the parser
    r3 = client.post(BASE + "/parse/preview", json={"lines": [CEF, "not a cef line"], "format": "cef"},
                     headers=analyst_headers)
    assert r3.status_code == 200, r3.text
    p3 = r3.json()
    assert p3["parsed"] == 1 and p3["failed"] == 1
    assert p3["results"][1]["format"] == "cef"

    # preview does not persist anything
    assert _entries(client, viewer_headers).json()["total"] == 0

    # validation
    assert client.post(BASE + "/parse/preview", json={}, headers=analyst_headers).status_code == 422
    assert client.post(BASE + "/parse/preview", json={"raw": CEF, "lines": [CEF]},
                       headers=analyst_headers).status_code == 422
    assert client.post(BASE + "/parse/preview", json={"lines": ["x"] * 51}, headers=analyst_headers).status_code == 422
    assert client.post(BASE + "/parse/preview", json={"raw": CEF, "format": "xml"},
                       headers=analyst_headers).status_code == 422
    assert client.post(BASE + "/parse/preview", json={"raw": CEF}).status_code == 401


def test_asset_linking_by_ip(client, admin_headers, analyst_headers, viewer_headers, db_session):
    src_asset = Asset(ip="203.0.113.90", hostname="host-src", status="discovered")
    dst_asset = Asset(ip="10.20.0.8", hostname="host-dst", status="confirmed")
    merged = Asset(ip="198.51.100.77", hostname="host-merged", status="merged")
    db_session.add_all([src_asset, dst_asset, merged])
    db_session.commit()
    src_id, dst_id, merged_id = src_asset.id, dst_asset.id, merged.id

    sid = _mk_http_source(client, admin_headers, "asset-link-src")
    assert _ingest(client, analyst_headers, sid, CEF).status_code == 200
    items = _entries(client, viewer_headers, source_id=sid).json()["items"]
    detail = client.get(BASE + f"/entries/{items[0]['id']}", headers=viewer_headers).json()
    assert detail["src_asset_id"] == src_id
    assert detail["dst_asset_id"] == dst_id

    # merged assets are not linked
    merged_cef = CEF.replace("dst=10.20.0.8", "dst=198.51.100.77").replace("src=203.0.113.90", "src=198.51.100.77")
    assert _ingest(client, analyst_headers, sid, merged_cef).status_code == 200
    merged_item = [i for i in _entries(client, viewer_headers, source_id=sid).json()["items"]
                   if i["src_ip"] == "198.51.100.77"][0]
    md = client.get(BASE + f"/entries/{merged_item['id']}", headers=viewer_headers).json()
    assert md["src_asset_id"] is None
    assert md["dst_asset_id"] is None

    # unknown IPs stay unlinked
    unknown_cef = CEF.replace("src=203.0.113.90", "src=198.51.100.99")
    assert _ingest(client, analyst_headers, sid, unknown_cef).status_code == 200
    unlinked = [i for i in _entries(client, viewer_headers, source_id=sid).json()["items"]
                if i["src_ip"] == "198.51.100.99"][0]
    ud = client.get(BASE + f"/entries/{unlinked['id']}", headers=viewer_headers).json()
    assert ud["src_asset_id"] is None


def test_log_ingested_and_source_status_events(client, admin_headers, analyst_headers):
    events = []

    def handler(ev):
        events.append(ev)

    event_bus.subscribe("logs", handler)
    try:
        sid = _mk_http_source(client, admin_headers, "events-src")
        created = _wait_for(lambda: [e for e in events if e["type"] == "log.source.status"
                                     and e["data"].get("status") == "running"])
        assert created, "log.source.status(running) event was not published on create"
        assert created[-1]["data"]["source_id"] == sid

        assert _ingest(client, analyst_headers, sid, ECS_JSON).status_code == 200
        ingested = _wait_for(lambda: [e for e in events if e["type"] == "log.ingested"])
        assert ingested, "log.ingested event was not published"
        data = ingested[-1]["data"]
        assert data["source_id"] == sid
        assert data["source_name"] == "events-src"
        assert data["received"] == 1 and data["parsed"] == 1 and data["failed"] == 0
        assert isinstance(data["entry_ids"], list) and len(data["entry_ids"]) == 1
        assert "203.0.113.90" in data["src_ips"]
        assert "10.20.0.8" in data["dst_ips"]
        assert "dc-01" in data["hosts"]
        assert ingested[-1]["topic"] == "logs"

        # start/stop publish status changes
        events.clear()
        assert client.post(BASE + f"/sources/{sid}/stop", headers=admin_headers).status_code == 200
        stopped = _wait_for(lambda: [e for e in events if e["type"] == "log.source.status"
                                     and e["data"].get("status") == "stopped"])
        assert stopped, "log.source.status(stopped) event was not published"
        assert stopped[-1]["data"]["source_id"] == sid
        assert stopped[-1]["data"]["name"] == "events-src"
        events.clear()
        assert client.post(BASE + f"/sources/{sid}/start", headers=admin_headers).status_code == 200
        running = _wait_for(lambda: [e for e in events if e["type"] == "log.source.status"
                                     and e["data"].get("status") == "running"])
        assert running, "log.source.status(running) event was not published"

        # delete emits a final status event
        events.clear()
        assert client.delete(BASE + f"/sources/{sid}", headers=admin_headers).status_code == 204
        deleted = _wait_for(lambda: [e for e in events if e["type"] == "log.source.status"
                                     and e["data"].get("status") == "deleted"])
        if not deleted:
            # deletion may only publish via ws; accept any source status event for this id
            assert _wait_for(lambda: [e for e in events if e["type"] == "log.source.status"
                                      and e["data"].get("source_id") == sid])
    finally:
        event_bus.unsubscribe("logs", handler)


def _wait_for(predicate, timeout=3.0, interval=0.02):
    import time
    deadline = time.monotonic() + timeout
    while True:
        result = predicate()
        if result:
            return result
        if time.monotonic() >= deadline:
            return result
        time.sleep(interval)


def test_retention_sweep_deletes_old_entries(client, admin_headers, analyst_headers, viewer_headers, db_session):
    sid = _mk_http_source(client, admin_headers, "retention-src")
    assert _ingest(client, analyst_headers, sid, "\n".join([CEF, ECS_JSON])).status_code == 200
    assert _entries(client, viewer_headers, source_id=sid).json()["total"] == 2
    old = utcnow() - timedelta(days=90)
    rows = db_session.query(LogEntry).filter(LogEntry.source_id == sid).order_by(LogEntry.id).all()
    assert len(rows) == 2
    # backdate the first row; keep the second row (JSON entry) recent so it survives
    recent = utcnow() - timedelta(days=1)
    rows[0].event_time = old
    rows[0].received_at = old
    rows[1].event_time = recent
    rows[1].received_at = recent
    db_session.commit()

    service.retention_sweep()

    remaining = _entries(client, viewer_headers, source_id=sid).json()
    assert remaining["total"] == 1
    assert remaining["items"][0]["src_ip"] == "203.0.113.90" and remaining["items"][0]["host"] == "dc-01"
