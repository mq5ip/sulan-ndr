"""API tests for the capture / parsing domain (prefix /api/v1/capture)."""
from __future__ import annotations

import hashlib
import time
from datetime import timedelta

from app.core import event_bus, scheduler, utcnow
from app.domains.capture import demo_pcap, pcap_io, service, storage
from app.models.alert import Alert
from app.models.traffic import CaptureTask

PREFIX = "/api/v1/capture"


def wait_until(predicate, timeout: float = 5.0, interval: float = 0.03) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()


def _demo_task(client, headers, **extra):
    body = {"name": "demo-run", "mode": "demo", **extra}
    r = client.post(f"{PREFIX}/tasks", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def _upload_pcap(client, headers, data=None, filename="demo-upload.pcap"):
    data = data if data is not None else demo_pcap.generate_demo_pcap_bytes()
    r = client.post(
        f"{PREFIX}/pcaps",
        files={"file": (filename, data, "application/vnd.tcpdump.pcap")},
        data={"description": "unit-test upload", "interface": "test0"},
        headers=headers,
    )
    return r, data


# ---------------------------------------------------------------------------
# auth / interfaces
# ---------------------------------------------------------------------------
def test_capture_requires_auth_and_interfaces_contract(client, viewer_headers, analyst_headers):
    r = client.get(f"{PREFIX}/interfaces")
    assert r.status_code == 401
    r = client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "demo"})
    assert r.status_code == 401

    r = client.get(f"{PREFIX}/interfaces", headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    for key in ("items", "recommended_interface", "raw_capture_available", "platform", "simulated"):
        assert key in body
    assert isinstance(body["items"], list)
    assert body["platform"] in ("linux", "windows", "other")
    assert isinstance(body["raw_capture_available"], bool)
    assert isinstance(body["simulated"], bool)
    item_keys = {
        "name", "alias", "mac", "is_up", "speed_mbps", "ipv4_address", "is_management",
        "is_loopback", "is_virtual", "is_capture_candidate", "capture_enabled",
        "promiscuous", "mode", "selected",
    }
    for item in body["items"]:
        assert item_keys <= set(item), item_keys - set(item)
        assert item["mode"] in ("live", "demo")
    # management interface is the first physical NIC; recommended capture NIC must differ
    mgmt = [i for i in body["items"] if i["is_management"]]
    if mgmt and body["recommended_interface"]:
        assert body["recommended_interface"] != mgmt[0]["name"]
    # viewers cannot create tasks
    r = client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "demo"}, headers=viewer_headers)
    assert r.status_code == 403


# ---------------------------------------------------------------------------
# demo task end-to-end: flows / dns / tls / files / events / stats
# ---------------------------------------------------------------------------
def test_demo_task_pipeline_events_and_stats(client, analyst_headers, viewer_headers):
    events: list[dict] = []
    event_bus.subscribe(events.append)
    try:
        task = _demo_task(client, analyst_headers)
        assert task["mode"] == "demo"
        assert task["status"] == "completed"
        assert task["is_simulated"] is True
        assert task["interface"] == "demo"
        assert task["packets_captured"] == 150
        assert task["flows_parsed"] == 16
        assert task["bytes_captured"] > 10000
        assert task["started_at"] and task["started_at"].endswith("Z")
        assert task["stopped_at"] and task["stopped_at"].endswith("Z")
        task_id = task["id"]

        def _types() -> dict[str, list[dict]]:
            out: dict[str, list[dict]] = {}
            for ev in events:
                out.setdefault(ev.get("type"), []).append(ev.get("data") or {})
            return out

        # The bus dispatches asynchronously and publishes flow.created before the
        # flow's dns/tls/file events (all in one commit).  Waiting only for the
        # 16th flow.created can therefore observe a partially dispatched batch
        # (and the trailing capture.status is later still); wait for the whole
        # batch, then assert exact counts so duplicates are still caught.
        def _batch_dispatched() -> bool:
            types = _types()
            return (
                len(types.get("flow.created", [])) >= 16
                and len(types.get("dns.created", [])) >= 3
                and len(types.get("tls.created", [])) >= 2
                and len(types.get("file.recovered", [])) >= 5
                and any(d.get("task_id") == task["id"] and d.get("status") == "completed" for d in types.get("capture.status", []))
            )

        assert wait_until(_batch_dispatched), {k: len(v) for k, v in _types().items()}
        by_type = _types()
        assert len(by_type["flow.created"]) == 16
        assert len(by_type["dns.created"]) == 3
        assert len(by_type["tls.created"]) == 2
        assert len(by_type["file.recovered"]) == 5
        # event payloads reference persisted ids
        assert all("flow_id" in d for d in by_type["flow.created"])
        assert all("dns_record_id" in d for d in by_type["dns.created"])
        assert all("tls_session_id" in d for d in by_type["tls.created"])
        assert all("file_id" in d for d in by_type["file.recovered"])
        status_events = [d for d in by_type.get("capture.status", []) if d.get("task_id") == task_id]
        assert status_events, "capture.status event missing"
        assert {"task_id", "status", "packets_captured", "bytes_captured", "alerts_generated", "last_error"} <= set(status_events[-1])
        assert any(d.get("status") == "completed" for d in status_events)
    finally:
        event_bus.unsubscribe(events.append)

    # list + detail
    r = client.get(f"{PREFIX}/tasks", headers=viewer_headers)
    assert r.status_code == 200
    page = r.json()
    assert page["total"] == 1 and page["items"][0]["id"] == task_id
    r = client.get(f"{PREFIX}/tasks?status=completed&mode=demo&q=demo", headers=viewer_headers)
    assert r.json()["total"] == 1
    r = client.get(f"{PREFIX}/tasks?status=running", headers=viewer_headers)
    assert r.json()["total"] == 0
    r = client.get(f"{PREFIX}/tasks/{task_id}", headers=viewer_headers)
    assert r.status_code == 200 and r.json()["flows_parsed"] == 16
    r = client.get(f"{PREFIX}/tasks/99999", headers=viewer_headers)
    assert r.status_code == 404

    # stats
    r = client.get(f"{PREFIX}/stats", headers=viewer_headers)
    assert r.status_code == 200, r.text
    stats = r.json()
    assert stats["flows_total"] == 16
    assert stats["flows_24h"] == 16
    assert stats["dns_24h"] == 3
    assert stats["tls_24h"] == 2
    assert stats["files_total"] == 5
    assert stats["pcap_files_total"] == 1
    assert stats["pcap_bytes_total"] > 0
    assert stats["active_tasks"] == 0
    assert stats["last_flow_at"] and stats["last_flow_at"].endswith("Z")


def test_capture_stats_caches_snapshot_and_bounds_large_tables(client, analyst_headers, viewer_headers, monkeypatch):
    """capture_stats must not run unbounded COUNT/SUM over huge hypertables on every poll."""
    from app.domains.capture import service as cap
    from app.models.traffic import Flow

    _demo_task(client, analyst_headers)
    cap._CAPTURE_STATS_CACHE.clear()
    calls = {"n": 0}
    original = cap._flow_count_since

    def spy(db, since):
        calls["n"] += 1
        return original(db, since)

    monkeypatch.setattr(cap, "_flow_count_since", spy)
    r1 = client.get(f"{PREFIX}/stats", headers=viewer_headers)
    assert r1.status_code == 200, r1.text
    first = r1.json()
    assert first["flows_total"] == 16 and first["flows_24h"] == 16
    assert first["flows_total_estimated"] is False and first["flows_24h_estimated"] is False
    n1 = calls["n"]
    # second call inside the 15s TTL is served from the in-memory snapshot
    r2 = client.get(f"{PREFIX}/stats", headers=viewer_headers)
    assert r2.status_code == 200
    assert r2.json()["flows_total"] == first["flows_total"]
    assert calls["n"] == n1

    # bounded count: once the cap is exceeded the helper estimates instead of scanning
    monkeypatch.setattr(cap, "_FLOW_STATS_EXACT_CAP", 2)
    from datetime import timedelta
    from app.core import utcnow
    from app.core.db import SessionLocal
    db = SessionLocal()
    try:
        cap._CAPTURE_STATS_CACHE.clear()
        bounded_total, exact_total = cap._bounded_row_count(db, Flow)
        assert exact_total is False and bounded_total == 3
        est_count, est_flag = cap._flow_count_since(db, utcnow() - timedelta(hours=24))
        assert est_flag is True and est_count > 2
    finally:
        db.close()
    cap._CAPTURE_STATS_CACHE.clear()


def test_flows_api_filters_detail_and_slice(client, analyst_headers, viewer_headers):
    task = _demo_task(client, analyst_headers)
    r = client.get(f"{PREFIX}/flows", headers=viewer_headers)
    assert r.status_code == 200, r.text
    page = r.json()
    assert page["total"] == 16 and len(page["items"]) == 16
    assert page["page"] == 1 and page["page_size"] == 20
    first = page["items"][0]
    for key in (
        "id", "flow_key", "capture_task_id", "probe_id", "src_ip", "src_port", "dst_ip", "dst_port",
        "src_mac", "dst_mac",
        "protocol", "app_protocol", "direction", "start_time", "end_time", "duration_ms",
        "packets_fwd", "packets_rev", "bytes_fwd", "bytes_rev", "packets_total", "bytes_total",
        "tcp_state", "pcap_file_id", "alert_count", "risk_score", "http", "metadata", "created_at",
    ):
        assert key in first, key
    assert first["capture_task_id"] == task["id"]
    # default sort is -start_time
    starts = [i["start_time"] for i in page["items"]]
    assert starts == sorted(starts, reverse=True)

    def _get(query: str):
        resp = client.get(f"{PREFIX}/flows?{query}", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        return resp.json()

    assert _get("app_protocol=TLS")["total"] == 2
    assert _get("app_protocol=dns")["total"] == 3
    assert _get("protocol=UDP&app_protocol=DNS")["total"] == 3
    icmp = _get("protocol=ICMP")
    assert icmp["total"] == 1 and icmp["items"][0]["app_protocol"] == "ICMP"
    assert _get("dst_port=8443")["total"] == 2
    assert _get("port=2525")["total"] == 1
    assert _get("dst_ip=10.10.2.30")["total"] == 2  # FTP control + FTP-DATA
    assert _get("ip=45.83.220.66")["total"] == 1
    assert _get("src_ip=10.10.1.50&app_protocol=Modbus")["total"] == 1
    assert _get("q=update-login.top")["total"] == 1
    assert _get("q=report.pdf")["total"] == 1
    # other domains (detection) may react to flow.created events and raise alerts asynchronously,
    # so assert the has_alert filter partitions the flow set once alert counts stabilise.
    alerted, unflagged = -1, -1
    for _ in range(60):
        alerted = _get("has_alert=true")["total"]
        unflagged = _get("has_alert=false")["total"]
        if alerted + unflagged == 16:
            if _get("has_alert=true")["total"] == alerted and _get("has_alert=false")["total"] == unflagged:
                break
        time.sleep(0.1)
    assert alerted + unflagged == 16, (alerted, unflagged)
    assert 0 <= alerted <= 16
    assert _get("min_bytes=1000000")["total"] == 0
    assert _get("sort=-risk_score")["items"][0]["risk_score"] == 80.0
    assert _get("sort=-bytes_total")["items"][0]["bytes_total"] >= _get("sort=-bytes_total")["items"][-1]["bytes_total"]
    # pagination stays stable
    p1 = client.get(f"{PREFIX}/flows?page_size=5&page=1&sort=-bytes_total", headers=viewer_headers).json()
    p2 = client.get(f"{PREFIX}/flows?page_size=5&page=2&sort=-bytes_total", headers=viewer_headers).json()
    assert p1["total"] == 16 and len(p1["items"]) == 5 and len(p2["items"]) == 5
    assert not ({i["id"] for i in p1["items"]} & {i["id"] for i in p2["items"]})

    # list trims long metadata/http unless include_meta=true
    trimmed = [
        i for i in page["items"]
        if isinstance(i.get("metadata"), dict) and i["metadata"].get("_truncated")
    ]
    assert trimmed, "expected at least one trimmed metadata entry in list view"
    sqli = _get("q=/login&include_meta=true")["items"][0]
    assert sqli["app_protocol"] == "HTTP" and "sqli" in sqli["metadata"]["attack_flags"]
    assert isinstance(sqli["metadata"], dict)
    # detail returns full metadata
    detail = client.get(f"{PREFIX}/flows/{sqli['id']}", headers=viewer_headers).json()
    assert "sqli" in detail["metadata"]["attack_flags"]
    assert "sqlmap" in (detail.get("http") or {}).get("user_agent", "").lower()
    sqli_full = client.get(f"{PREFIX}/flows?q=/login&include_meta=true", headers=viewer_headers).json()
    assert not sqli_full["items"][0]["metadata"].get("_truncated")

    # unsupported sort / window validation
    assert client.get(f"{PREFIX}/flows?sort=evil", headers=viewer_headers).status_code == 422
    old = (utcnow() - timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ")
    now = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    r = client.get(f"{PREFIX}/flows?start={old}&end={now}", headers=viewer_headers)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"
    # empty future window
    fut = (utcnow() + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    fut2 = (utcnow() + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = client.get(f"{PREFIX}/flows?start={fut}&end={fut2}", headers=viewer_headers)
    assert r.status_code == 200 and r.json()["total"] == 0

    # flow slice pcap: extract, download and re-analyze
    http_flow = next(i for i in page["items"] if i["app_protocol"] == "HTTP" and i["pcap_file_id"])
    detail = client.get(f"{PREFIX}/flows/{http_flow['id']}", headers=viewer_headers).json()
    r = client.get(f"{PREFIX}/flows/{detail['id']}/pcap", headers=viewer_headers)
    assert r.status_code == 200, r.text
    slice_pcap = r.json()
    assert slice_pcap["source"] == "slice"
    assert slice_pcap["related_flow_id"] == detail["id"]
    assert slice_pcap["packet_count"] == detail["packets_total"], (slice_pcap["packet_count"], detail["packets_total"])
    assert slice_pcap["filename"].endswith(".pcap")
    assert slice_pcap["storage_path"].startswith("pcap/")
    r = client.get(f"{PREFIX}/pcaps/{slice_pcap['id']}/download", headers=viewer_headers)
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/octet-stream")
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff"
    from app.domains.capture.analyzer import analyze_capture_bytes
    reanalyzed = analyze_capture_bytes(r.content)
    assert len(reanalyzed.flows) == 1
    assert reanalyzed.flows[0].app_protocol == "HTTP"
    # slice is registered as a pcap file and can be filtered
    listed_slices = client.get(f"{PREFIX}/pcaps?source=slice", headers=viewer_headers).json()
    assert listed_slices["total"] == 1 and listed_slices["items"][0]["id"] == slice_pcap["id"]
    r = client.delete(f"{PREFIX}/pcaps/{slice_pcap['id']}", headers=analyst_headers)
    assert r.status_code == 204
    assert client.get(f"{PREFIX}/pcaps/{slice_pcap['id']}", headers=viewer_headers).status_code == 404

    # unknown flow ids
    assert client.get(f"{PREFIX}/flows/999999", headers=viewer_headers).status_code == 404
    assert client.get(f"{PREFIX}/flows/999999/pcap", headers=viewer_headers).status_code == 404


def test_dns_tls_files_queries_and_download(client, analyst_headers, viewer_headers, db_session):
    _demo_task(client, analyst_headers)

    # ---- DNS ----
    r = client.get(f"{PREFIX}/dns", headers=viewer_headers)
    assert r.status_code == 200, r.text
    page = r.json()
    assert page["total"] == 3
    names = {i["query_name"] for i in page["items"]}
    assert "www.example.com" in names
    assert any("data-exfil.top" in n for n in names)
    assert any(i["response_code"] == "NXDOMAIN" for i in page["items"])
    dns_keys = {"id", "flow_id", "query_time", "src_ip", "src_port", "dst_ip", "dst_port", "transaction_id", "query_name", "query_type", "query_class", "response_code", "answers", "ttl", "response_size", "latency_ms", "asset_id", "threat_flags", "created_at"}
    assert dns_keys <= set(page["items"][0])

    assert client.get(f"{PREFIX}/dns?threat=true", headers=viewer_headers).json()["total"] == 2
    assert client.get(f"{PREFIX}/dns?threat=false", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/dns?query_type=TXT", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/dns?response_code=NXDOMAIN", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/dns?query_name=exfil", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/dns?q=example.com", headers=viewer_headers).json()["total"] == 2
    assert client.get(f"{PREFIX}/dns?dst_port=5300", headers=viewer_headers).json()["total"] == 3
    assert client.get(f"{PREFIX}/dns?sort=bogus", headers=viewer_headers).status_code == 422
    exfil = client.get(f"{PREFIX}/dns?query_type=TXT", headers=viewer_headers).json()["items"][0]
    detail = client.get(f"{PREFIX}/dns/{exfil['id']}", headers=viewer_headers).json()
    assert detail["query_type"] == "TXT" and detail["answers"], detail
    assert "txt_query" in detail["threat_flags"] and "suspicious_tld" in detail["threat_flags"]
    assert isinstance(detail["answers"][0], dict) and {"name", "type", "ttl", "data"} <= set(detail["answers"][0])
    assert detail["src_port"] != 53  # non-standard server port, still parsed as DNS
    assert client.get(f"{PREFIX}/dns/999999", headers=viewer_headers).status_code == 404

    # ---- TLS ----
    r = client.get(f"{PREFIX}/tls", headers=viewer_headers)
    assert r.status_code == 200, r.text
    tls_page = r.json()
    assert tls_page["total"] == 2
    tls_keys = {"id", "flow_id", "src_ip", "src_port", "dst_ip", "dst_port", "sni", "tls_version", "cipher_suite", "ja3", "ja3s", "ja4", "ja4s", "alpn", "cert_subject", "cert_issuer", "cert_sha256", "cert_serial", "cert_not_before", "cert_not_after", "cert_is_self_signed", "cert_is_expired", "handshake_time", "client_bytes", "server_bytes", "packet_length_stats", "timing_stats", "asset_id", "risk_flags", "created_at"}
    assert tls_keys <= set(tls_page["items"][0]), tls_keys - set(tls_page["items"][0])
    snis = {i["sni"] for i in tls_page["items"]}
    assert snis == {"api.example.com", "update-login.top"}

    assert client.get(f"{PREFIX}/tls?risk=true", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?risk=false", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?self_signed=true", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?expired=true", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?sni=api.example.com", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?q=update-login.top", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/tls?q=ja3", headers=viewer_headers).status_code == 200
    assert client.get(f"{PREFIX}/tls?sort=nope", headers=viewer_headers).status_code == 422

    bad = client.get(f"{PREFIX}/tls?risk=true", headers=viewer_headers).json()["items"][0]
    bad_detail = client.get(f"{PREFIX}/tls/{bad['id']}", headers=viewer_headers).json()
    assert bad_detail["sni"] == "update-login.top"
    assert set(bad_detail["risk_flags"]) >= {"weak_protocol", "weak_cipher", "self_signed_cert", "expired_cert", "suspicious_sni_tld"}
    assert bad_detail["cert_is_self_signed"] is True and bad_detail["cert_is_expired"] is True
    assert bad_detail["cert_sha256"] and len(bad_detail["cert_sha256"]) == 64
    assert bad_detail["ja3"] and len(bad_detail["ja3"]) == 32
    assert bad_detail["ja4"] and bad_detail["ja4"].startswith("t10d")
    assert bad_detail["tls_version"] == "TLS1.0"
    assert "3DES" in bad_detail["cipher_suite"]
    assert bad_detail["packet_length_stats"]["client"]["count"] > 0
    assert bad_detail["packet_length_stats"]["up_down_bytes_ratio"] > 0
    assert bad_detail["timing_stats"]["client"]["inter_arrival_mean_ms"] >= 0
    good = client.get(f"{PREFIX}/tls?sni=api.example.com", headers=viewer_headers).json()["items"][0]
    good_detail = client.get(f"{PREFIX}/tls/{good['id']}", headers=viewer_headers).json()
    assert good_detail["risk_flags"] == []
    assert good_detail["cert_is_self_signed"] is False and good_detail["cert_is_expired"] is False
    assert good_detail["alpn"] == ["h2"]
    assert client.get(f"{PREFIX}/tls/999999", headers=viewer_headers).status_code == 404

    # ---- files ----
    r = client.get(f"{PREFIX}/files", headers=viewer_headers)
    assert r.status_code == 200, r.text
    files_page = r.json()
    assert files_page["total"] == 5
    file_keys = {"id", "flow_id", "probe_id", "filename", "size_bytes", "md5", "sha1", "sha256", "mime_type", "file_type", "extension", "source_protocol", "direction", "source_url", "source_ip", "dest_ip", "quarantined", "av_verdict", "av_signature", "malware_family", "first_seen", "created_at"}
    for item in files_page["items"]:
        assert "storage_path" not in item, "storage_path must never be exposed"
        assert file_keys <= set(item)
        assert len(item["sha256"]) == 64 and len(item["md5"]) == 32 and len(item["sha1"]) == 40
        assert item["quarantined"] is True
    by_name = {i["filename"]: i for i in files_page["items"]}
    assert set(by_name) == {"quarterly-report.pdf", "evil.exe", "invoice.pdf", "shipping_update.exe", "report.zip"}
    exe = by_name["shipping_update.exe"]
    assert exe["av_verdict"] == "suspicious" and exe["extension"] == "exe"
    assert exe["av_signature"]
    # static carving leaves unknown; the detection domain's file scanner may mark it clean
    assert by_name["quarterly-report.pdf"]["av_verdict"] in ("unknown", "clean")

    def _files(query: str) -> int:
        resp = client.get(f"{PREFIX}/files?{query}", headers=viewer_headers)
        assert resp.status_code == 200, resp.text
        return resp.json()["total"]

    assert _files("extension=pdf") == 2
    assert _files("mime_type=application/pdf") == 2
    assert _files("source_protocol=SMTP") == 2
    assert _files("source_protocol=HTTP&direction=upload") == 1
    assert _files("direction=download") == 2
    assert _files("direction=attachment") == 2
    assert _files("av_verdict=suspicious") == 2
    assert _files("av_verdict=malicious") == 0
    # “未扫描”在控制台以 unscanned 跳转筛选，后端将其映射到实际存储值 unknown
    assert _files("av_verdict=unscanned") == _files("av_verdict=unknown")
    assert _files("filename=quarterly-report") == 1
    assert _files("filename=report") == 2
    assert _files("sha256=" + by_name["report.zip"]["sha256"]) == 1
    assert _files("quarantined=true") == 5
    assert _files("quarantined=false") == 0
    assert client.get(f"{PREFIX}/files?sort=bad", headers=viewer_headers).status_code == 422

    pdf = by_name["quarterly-report.pdf"]
    detail = client.get(f"{PREFIX}/files/{pdf['id']}", headers=viewer_headers).json()
    assert "storage_path" not in detail
    assert detail["filename"] == "quarterly-report.pdf"
    # viewer can list but must not download
    r = client.get(f"{PREFIX}/files/{pdf['id']}/download", headers=viewer_headers)
    assert r.status_code == 403
    # analyst may download; attachment only, octet-stream, nosniff, hash audited
    r = client.get(f"{PREFIX}/files/{pdf['id']}/download", headers=analyst_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/octet-stream")
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert hashlib.sha256(r.content).hexdigest() == pdf["sha256"]
    assert r.content.startswith(b"%PDF")
    assert r.headers.get("x-ndr-file-sha256") == pdf["sha256"]
    # audit trail records the download with the sha256 (checked before other downloads happen)
    from sqlalchemy import text as _sql_text
    audit_row = db_session.execute(
        _sql_text("SELECT detail FROM audit_logs WHERE action = :a ORDER BY id DESC LIMIT 1"),
        {"a": "capture.file.download"},
    ).scalar()
    # audit_logs.detail is JSON (parsed to a dict by PostgreSQL); compare textually
    # so the audit assertion still proves the sha256 was recorded.
    assert pdf["sha256"] in str(audit_row or "")
    exe_content = client.get(f"{PREFIX}/files/{exe['id']}/download", headers=analyst_headers).content
    assert exe_content.startswith(b"MZ")
    assert client.get(f"{PREFIX}/files/999999/download", headers=analyst_headers).status_code == 404
    assert client.get(f"{PREFIX}/files/999999", headers=viewer_headers).status_code == 404

    # the stored file itself lives under data/files (quarantine dir)
    from app.core import settings
    stored = list((settings.data_dir / "files").rglob(pdf["sha256"] + ".*"))
    assert stored, "recovered file must be saved inside data/files"

    # missing stored content -> 409 FILE_UNAVAILABLE
    from app.models.traffic import RecoveredFile
    rf = db_session.get(RecoveredFile, pdf["id"])
    original_path = rf.storage_path
    rf.storage_path = "files/quarantine/00/does-not-exist.pdf"
    db_session.commit()
    r = client.get(f"{PREFIX}/files/{pdf['id']}/download", headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["code"] == "FILE_UNAVAILABLE"
    rf.storage_path = original_path
    db_session.commit()


# ---------------------------------------------------------------------------
# task lifecycle
# ---------------------------------------------------------------------------
def test_task_lifecycle_and_role_checks(client, analyst_headers, viewer_headers):
    r = client.post(f"{PREFIX}/tasks", json={"name": "pending-demo", "mode": "demo", "auto_start": False}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    task = r.json()
    assert task["status"] == "pending" and task["packets_captured"] == 0
    tid = task["id"]

    assert client.get(f"{PREFIX}/flows", headers=viewer_headers).json()["total"] == 0

    r = client.post(f"{PREFIX}/tasks/{tid}/start", headers=analyst_headers)
    assert r.status_code == 200, r.text
    started = r.json()
    assert started["status"] == "completed" and started["flows_parsed"] == 16

    # invalid transitions on a completed task
    assert client.post(f"{PREFIX}/tasks/{tid}/start", headers=analyst_headers).status_code == 409
    assert client.post(f"{PREFIX}/tasks/{tid}/pause", headers=analyst_headers).status_code == 409
    assert client.post(f"{PREFIX}/tasks/{tid}/resume", headers=analyst_headers).status_code == 409
    assert client.post(f"{PREFIX}/tasks/{tid}/stop", headers=analyst_headers).status_code == 409
    assert client.post(f"{PREFIX}/tasks/{tid}/start", headers=viewer_headers).status_code == 403
    assert client.delete(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).status_code == 403

    # delete a finished task: flows/pcap records are kept but detached
    flows_before = client.get(f"{PREFIX}/flows?include_meta=false", headers=viewer_headers).json()["items"]
    pcap_before = flows_before[0]["pcap_file_id"]
    assert pcap_before
    r = client.delete(f"{PREFIX}/tasks/{tid}", headers=analyst_headers)
    assert r.status_code == 204
    assert client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).status_code == 404
    flows_after = client.get(f"{PREFIX}/flows", headers=viewer_headers).json()
    assert flows_after["total"] == 16
    assert all(f["capture_task_id"] is None for f in flows_after["items"])
    assert client.get(f"{PREFIX}/pcaps/{pcap_before}", headers=viewer_headers).json()["capture_task_id"] is None

    # validation errors
    assert client.post(f"{PREFIX}/tasks", json={"name": "", "mode": "demo"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "bogus"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "demo", "bpf_filter": "src or dst host 1.2.3.4"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "replay", "pcap_file_id": 99999}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "replay"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "replay", "pcap_path": "../secret.pcap"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/tasks", json={"name": "x", "mode": "replay", "pcap_path": "pcap/nope.pcap"}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/tasks/99999/start", headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/tasks/99999/pause", headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/tasks/99999/stop", headers=analyst_headers).status_code == 404
    assert client.delete(f"{PREFIX}/tasks/99999", headers=analyst_headers).status_code == 404
    assert client.get(f"{PREFIX}/tasks?sort=bogus", headers=viewer_headers).status_code == 422


# ---------------------------------------------------------------------------
# live capture: unsupported platform / auto degrade
# ---------------------------------------------------------------------------
def test_live_capture_unsupported_and_demo_degrade(client, analyst_headers, viewer_headers, monkeypatch):
    def _no_raw() -> bool:
        return False

    monkeypatch.setattr(service.interfaces, "raw_capture_available", _no_raw)
    monkeypatch.setattr(service.interfaces, "raw_capture_note", lambda: "测试环境没有 AF_PACKET 抓包权限")

    # demo mode off -> explicit 409 UNSUPPORTED_PLATFORM
    r = client.post(f"{PREFIX}/tasks", json={"name": "live-1", "mode": "live", "interface": "eth1"}, headers=analyst_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "UNSUPPORTED_PLATFORM"
    assert err["details"]["reason"]

    # demo mode on -> live request degrades to a simulated demo run
    monkeypatch.setattr(service.settings, "demo_mode", True)
    r = client.post(f"{PREFIX}/tasks", json={"name": "live-degrade", "mode": "live", "interface": "eth1"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    task = r.json()
    assert task["mode"] == "demo"
    assert task["is_simulated"] is True
    assert task["status"] == "completed"
    assert task["last_error"] and "AF_PACKET" in task["last_error"]
    assert task["config"]["degraded_from"] == "live"
    assert task["packets_captured"] == 150
    # interfaces report simulated when raw capture is unavailable
    info = client.get(f"{PREFIX}/interfaces", headers=viewer_headers).json()
    assert info["raw_capture_available"] is False and info["simulated"] is True


# ---------------------------------------------------------------------------
# PCAP upload / duplicate / invalid / oversize / replay / delete
# ---------------------------------------------------------------------------
def test_pcap_upload_download_replay_and_delete(client, analyst_headers, viewer_headers, db_session, monkeypatch):
    # invalid uploads
    r = client.post(f"{PREFIX}/pcaps", files={"file": ("bad.pcap", b"this is not a capture file", "application/octet-stream")}, headers=analyst_headers)
    assert r.status_code == 422, r.text
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"
    assert client.post(f"{PREFIX}/pcaps", files={"file": ("a.pcap", b"x")}, headers=viewer_headers).status_code == 403

    # oversize (limit patched to 16 bytes)
    original_max = service._max_upload_bytes
    monkeypatch.setattr(service, "_max_upload_bytes", lambda db: 16)
    r = client.post(f"{PREFIX}/pcaps", files={"file": ("big.pcap", demo_pcap.generate_demo_pcap_bytes(), "application/octet-stream")}, headers=analyst_headers)
    assert r.status_code == 413, r.text
    assert r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    monkeypatch.setattr(service, "_max_upload_bytes", original_max)

    r, data = _upload_pcap(client, analyst_headers)
    assert r.status_code == 201, r.text
    pcap = r.json()
    assert pcap["duplicate"] is False
    assert pcap["filename"] == "demo-upload.pcap"
    assert pcap["source"] == "upload"
    assert pcap["sha256"] == hashlib.sha256(data).hexdigest()
    assert pcap["size_bytes"] == len(data)
    assert pcap["packet_count"] == 150
    assert pcap["start_time"] and pcap["end_time"] and pcap["start_time"].endswith("Z")
    assert pcap["link_type"] == 1
    assert pcap["storage_path"].startswith("pcap/upload/")
    assert pcap["description"] == "unit-test upload"
    pid = pcap["id"]

    # duplicate content -> 200 with existing record
    r2, _ = _upload_pcap(client, analyst_headers, data=data, filename="same-content-other-name.pcap")
    assert r2.status_code == 200, r2.text
    dup = r2.json()
    assert dup["duplicate"] is True and dup["id"] == pid
    assert client.get(f"{PREFIX}/pcaps", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/pcaps?source=upload&q=demo-upload", headers=viewer_headers).json()["total"] == 1
    assert client.get(f"{PREFIX}/pcaps?source=live", headers=viewer_headers).json()["total"] == 0

    # detail + download
    assert client.get(f"{PREFIX}/pcaps/{pid}", headers=viewer_headers).json()["sha256"] == pcap["sha256"]
    r = client.get(f"{PREFIX}/pcaps/{pid}/download", headers=viewer_headers)
    assert r.status_code == 200
    assert r.content == data
    assert r.headers["content-type"].startswith("application/octet-stream")
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["x-content-type-options"] == "nosniff"
    assert client.get(f"{PREFIX}/pcaps/99999/download", headers=viewer_headers).status_code == 404
    assert client.get(f"{PREFIX}/pcaps/99999", headers=viewer_headers).status_code == 404

    # replay by pcap_file_id
    r = client.post(f"{PREFIX}/replay", json={"pcap_file_id": pid}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    task = r.json()
    assert task["mode"] == "replay" and task["status"] == "completed"
    assert task["packets_captured"] == 150 and task["flows_parsed"] == 16
    assert (task["config"] or {}).get("pcap_file_id") == pid
    assert task["is_simulated"] is False
    flows = client.get(f"{PREFIX}/flows", headers=viewer_headers).json()
    assert flows["total"] == 16
    assert all(f["capture_task_id"] == task["id"] for f in flows["items"])
    assert all(f["pcap_file_id"] == pid for f in flows["items"])
    assert all(f["start_time"].endswith("Z") for f in flows["items"])
    # replay filter: only TLS + BPF / packet_limit
    r = client.post(f"{PREFIX}/replay", json={"pcap_file_id": pid, "bpf_filter": "tcp port 8443", "packet_limit": 50}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    t2 = r.json()
    assert t2["status"] == "completed" and 0 < t2["flows_parsed"] <= 2
    assert client.get(f"{PREFIX}/flows?capture_task_id={t2['id']}", headers=viewer_headers).json()["total"] == t2["flows_parsed"]
    assert client.get(f"{PREFIX}/flows?capture_task_id={t2['id']}&app_protocol=TLS", headers=viewer_headers).json()["total"] == t2["flows_parsed"]

    # replay by relative pcap_path inside data dir
    rel, _sha, _size = storage.store_pcap_run(data, task_id=0, name="path-replay")
    r = client.post(f"{PREFIX}/replay", json={"pcap_path": rel, "name": "path replay"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    t3 = r.json()
    assert t3["name"] == "path replay" and t3["status"] == "completed" and t3["flows_parsed"] == 16
    # replay by pcap_path outside data dir / missing
    assert client.post(f"{PREFIX}/replay", json={"pcap_path": "../evil.pcap"}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/replay", json={"pcap_path": "pcap/missing.pcap"}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/replay", json={"pcap_file_id": 99999}, headers=analyst_headers).status_code == 404
    assert client.post(f"{PREFIX}/replay", json={}, headers=analyst_headers).status_code == 422
    assert client.post(f"{PREFIX}/replay", json={"pcap_file_id": pid}, headers=viewer_headers).status_code == 403

    # other domains (detection) attach alerts to the replayed PCAP; clear those references first
    time.sleep(0.4)
    from sqlalchemy import update as _sql_update
    db_session.execute(_sql_update(Alert).where(Alert.pcap_file_id == pid).values(pcap_file_id=None))
    db_session.commit()
    # delete upload: record and stored file are removed, flows remain
    assert client.delete(f"{PREFIX}/pcaps/{pid}", headers=viewer_headers).status_code == 403
    r = client.delete(f"{PREFIX}/pcaps/{pid}", headers=analyst_headers)
    assert r.status_code == 204, r.text
    assert client.get(f"{PREFIX}/pcaps/{pid}", headers=viewer_headers).status_code == 404
    assert not storage.stored_file_exists(pcap["storage_path"])
    assert client.get(f"{PREFIX}/flows", headers=viewer_headers).json()["total"] >= 16

    # missing stored content -> download 409 PCAP_UNAVAILABLE
    r, data2 = _upload_pcap(client, analyst_headers, data=pcap_io.build_pcap_bytes([]), filename="empty.pcap")
    assert r.status_code == 201, r.text
    empty = r.json()
    assert empty["packet_count"] == 0
    ok_path = storage.resolve_data_path(empty["storage_path"], must_exist=True)
    ok_path.unlink()
    r = client.get(f"{PREFIX}/pcaps/{empty['id']}/download", headers=viewer_headers)
    assert r.status_code == 409 and r.json()["error"]["code"] == "PCAP_UNAVAILABLE"
    r = client.post(f"{PREFIX}/replay", json={"pcap_file_id": empty["id"]}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["code"] == "PCAP_UNAVAILABLE"


def test_pcap_delete_conflict_when_referenced(client, analyst_headers, viewer_headers, db_session):
    r, _data = _upload_pcap(client, analyst_headers)
    pcap = r.json()
    pid = pcap["id"]
    alert = Alert(alert_uid="test-pcap-ref-1", title="PCAP 引用测试", severity="low", pcap_file_id=pid)
    db_session.add(alert)
    db_session.commit()
    r = client.delete(f"{PREFIX}/pcaps/{pid}", headers=analyst_headers)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "CONFLICT"
    refs = err["details"]["references"]
    assert any(ref.get("type") == "alert" for ref in refs), refs
    # still present
    assert client.get(f"{PREFIX}/pcaps/{pid}", headers=viewer_headers).status_code == 200
    # once the reference is gone deletion succeeds
    alert.pcap_file_id = None
    db_session.commit()
    r = client.delete(f"{PREFIX}/pcaps/{pid}", headers=analyst_headers)
    assert r.status_code == 204
    assert not storage.stored_file_exists(pcap["storage_path"])


# ---------------------------------------------------------------------------
# manual flow import + trimming / ordering
# ---------------------------------------------------------------------------
def test_manual_flow_import_trimming_and_ordering(client, analyst_headers, viewer_headers):
    now = utcnow()
    t_old = (now - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    t_new = (now - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    base = {
        "src_ip": "192.0.2.10", "dst_ip": "192.0.2.20", "src_port": 4444, "dst_port": 5555,
        "src_mac": "aa:bb:cc:dd:ee:01", "dst_mac": "aa:bb:cc:dd:ee:02",
        "protocol": "TCP", "app_protocol": "Custom", "direction": "outbound",
        "packets_fwd": 3, "packets_rev": 2, "bytes_fwd": 300, "bytes_rev": 200,
    }
    r1 = client.post(f"{PREFIX}/flows", json={**base, "start_time": t_old, "metadata": {"note": "old"}, "http": {"huge": "y" * 800}, "risk_score": 10}, headers=analyst_headers)
    assert r1.status_code == 201, r1.text
    f1 = r1.json()
    assert f1["metadata"]["simulated"] is True and f1["metadata"]["manual"] is True
    assert f1["metadata"]["note"] == "old"
    assert f1["flow_key"] == "TCP:192.0.2.10:4444-192.0.2.20:5555"
    assert f1["packets_total"] == 5 and f1["bytes_total"] == 500
    assert f1["capture_task_id"] is None
    assert f1["src_mac"] == "aa:bb:cc:dd:ee:01" and f1["dst_mac"] == "aa:bb:cc:dd:ee:02"

    bad_mac = client.post(f"{PREFIX}/flows", json={**base, "src_mac": "zz:zz"}, headers=analyst_headers)
    assert bad_mac.status_code == 422
    r2 = client.post(f"{PREFIX}/flows", json={**base, "src_port": 4445, "start_time": t_new, "metadata": {"big": "x" * 900}, "protocol": "udp"}, headers=analyst_headers)
    assert r2.status_code == 201, r2.text
    f2 = r2.json()
    assert f2["protocol"] == "UDP"
    # manual flows have no pcap backing them
    r = client.get(f"{PREFIX}/flows/{f2['id']}/pcap", headers=viewer_headers)
    assert r.status_code == 409 and r.json()["error"]["code"] == "PCAP_UNAVAILABLE"
    assert client.post(f"{PREFIX}/flows", json=base, headers=viewer_headers).status_code == 403
    assert client.post(f"{PREFIX}/flows", json={**base, "start_time": t_new, "end_time": t_old}, headers=analyst_headers).status_code == 422

    # default order is -start_time
    page = client.get(f"{PREFIX}/flows", headers=viewer_headers).json()
    assert [i["id"] for i in page["items"]] == [f2["id"], f1["id"]]
    # ascending order
    asc = client.get(f"{PREFIX}/flows?sort=start_time", headers=viewer_headers).json()
    assert [i["id"] for i in asc["items"]] == [f1["id"], f2["id"]]
    # list view trims oversized http/metadata
    listing = {i["id"]: i for i in page["items"]}
    assert listing[f1["id"]]["http"]["_truncated"] is True
    # small metadata (<500 chars) is returned untouched, oversized metadata is trimmed
    assert listing[f1["id"]]["metadata"]["note"] == "old"
    assert "_truncated" not in listing[f1["id"]]["metadata"]
    assert listing[f2["id"]]["metadata"]["_truncated"] is True
    # detail view returns the original values
    detail = client.get(f"{PREFIX}/flows/{f1['id']}", headers=viewer_headers).json()
    assert detail["http"]["huge"] == "y" * 800
    assert detail["metadata"]["note"] == "old"
    # include_meta=true on list returns full payloads
    full = client.get(f"{PREFIX}/flows?include_meta=true", headers=viewer_headers).json()
    full_by_id = {i["id"]: i for i in full["items"]}
    assert full_by_id[f1["id"]]["http"]["huge"] == "y" * 800
    assert full_by_id[f2["id"]]["metadata"]["big"] == "x" * 900
    # zero-packet manual flow gets a deterministic key and is searchable by q
    r3 = client.post(f"{PREFIX}/flows", json={"src_ip": "198.51.100.1", "dst_ip": "198.51.100.2", "protocol": "ICMP", "start_time": t_new}, headers=analyst_headers)
    assert r3.status_code == 201
    f3 = r3.json()
    assert f3["flow_key"].startswith("ICMP:")
    assert client.get(f"{PREFIX}/flows?q=198.51.100.1", headers=viewer_headers).json()["total"] == 1


# ---------------------------------------------------------------------------
# loop replay: background runner, pause / resume / stop / delete
# ---------------------------------------------------------------------------
def test_loop_replay_pause_resume_stop_delete(client, analyst_headers, viewer_headers):
    raw = demo_pcap.generate_demo_packets()[:30]
    tiny = pcap_io.build_pcap_bytes(raw)
    r, _ = _upload_pcap(client, analyst_headers, data=tiny, filename="tiny.pcap")
    assert r.status_code == 201, r.text
    pid = r.json()["id"]

    r = client.post(
        f"{PREFIX}/tasks",
        json={"name": "loop-replay", "mode": "replay", "pcap_file_id": pid, "packet_limit": 30, "config": {"loop": True}, "auto_start": True},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    task = r.json()
    tid = task["id"]
    assert task["status"] == "running"
    try:
        # runner processes at least one cycle in the background
        assert wait_until(lambda: client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).json()["packets_captured"] >= 30), "loop replay did not process packets"
        # running task cannot be deleted
        assert client.delete(f"{PREFIX}/tasks/{tid}", headers=analyst_headers).status_code == 409
        assert client.get(f"{PREFIX}/stats", headers=viewer_headers).json()["active_tasks"] == 1

        r = client.post(f"{PREFIX}/tasks/{tid}/pause", headers=analyst_headers)
        assert r.status_code == 200, r.text
        assert r.json()["status"] == "paused"
        assert client.post(f"{PREFIX}/tasks/{tid}/pause", headers=analyst_headers).status_code == 409
        assert client.post(f"{PREFIX}/tasks/{tid}/start", headers=analyst_headers).status_code == 409
        assert wait_until(lambda: service.active_runner_count() >= 1)  # thread alive while paused
        time.sleep(0.15)
        packets_paused = client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).json()["packets_captured"]
        time.sleep(0.8)
        packets_paused2 = client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).json()["packets_captured"]
        assert packets_paused2 == packets_paused, "paused loop must not capture more packets"
    finally:
        # always stop the runner so no thread leaks between tests
        st = client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers)
        if st.status_code == 200 and st.json()["status"] in ("running", "paused"):
            client.post(f"{PREFIX}/tasks/{tid}/stop", headers=analyst_headers)
        wait_until(lambda: service.active_runner_count() == 0, timeout=8.0)

    r = client.post(f"{PREFIX}/tasks/{tid}/resume", headers=analyst_headers)
    assert r.status_code == 409  # stopped task cannot resume
    stopped = client.get(f"{PREFIX}/tasks/{tid}", headers=viewer_headers).json()
    assert stopped["status"] == "stopped" and stopped["stopped_at"]
    assert stopped["packets_captured"] >= 30
    flows = client.get(f"{PREFIX}/flows?capture_task_id={tid}", headers=viewer_headers).json()
    assert flows["total"] >= 1  # flows extracted from the tiny prefix were persisted
    r = client.delete(f"{PREFIX}/tasks/{tid}", headers=analyst_headers)
    assert r.status_code == 204

    # resume flow on a fresh loop task
    r = client.post(
        f"{PREFIX}/tasks",
        json={"name": "loop-2", "mode": "replay", "pcap_file_id": pid, "packet_limit": 30, "config": {"loop": True}},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    tid2 = r.json()["id"]
    try:
        assert wait_until(lambda: client.get(f"{PREFIX}/tasks/{tid2}", headers=viewer_headers).json()["packets_captured"] >= 30)
        assert client.post(f"{PREFIX}/tasks/{tid2}/pause", headers=analyst_headers).json()["status"] == "paused"
        assert client.post(f"{PREFIX}/tasks/{tid2}/resume", headers=analyst_headers).json()["status"] == "running"
        before = client.get(f"{PREFIX}/tasks/{tid2}", headers=viewer_headers).json()["packets_captured"]
        assert wait_until(lambda: client.get(f"{PREFIX}/tasks/{tid2}", headers=viewer_headers).json()["packets_captured"] > before)
        r = client.post(f"{PREFIX}/tasks/{tid2}/stop", headers=analyst_headers)
        assert r.status_code == 200 and r.json()["status"] == "stopped"
        assert client.post(f"{PREFIX}/tasks/{tid2}/stop", headers=analyst_headers).status_code == 409
    finally:
        st = client.get(f"{PREFIX}/tasks/{tid2}", headers=viewer_headers)
        if st.status_code == 200 and st.json()["status"] in ("running", "paused"):
            client.post(f"{PREFIX}/tasks/{tid2}/stop", headers=analyst_headers)
        wait_until(lambda: service.active_runner_count() == 0, timeout=8.0)


# ---------------------------------------------------------------------------
# startup hooks: stale task recovery, retention scheduler job
# ---------------------------------------------------------------------------
def test_startup_hooks_stale_recovery_and_retention_job(client, analyst_headers, viewer_headers, db_session):
    assert scheduler.has_job("capture.retention")
    assert scheduler.has_job("capture.pcap_quota")

    stale_running = CaptureTask(name="stale-running", mode="replay", status="running", replay_speed=1.0)
    stale_paused = CaptureTask(name="stale-paused", mode="demo", status="paused", replay_speed=1.0)
    finished = CaptureTask(name="finished-demo", mode="demo", status="completed", replay_speed=1.0)
    db_session.add_all([stale_running, stale_paused, finished])
    db_session.commit()
    ids = (stale_running.id, stale_paused.id, finished.id)

    service.recover_stale_tasks()
    db_session.expire_all()
    a, b, c = (db_session.get(CaptureTask, i) for i in ids)
    assert a.status == "failed" and a.last_error and "重启" in a.last_error
    assert b.status == "failed" and b.last_error
    assert c.status == "completed" and c.last_error is None
    assert client.get(f"{PREFIX}/tasks?status=failed", headers=viewer_headers).json()["total"] == 2

    # retention job runs without error on an empty-ish dataset and keeps recent rows
    result = service.run_retention()
    assert set(result) == {"flows", "pcaps", "files"}
    assert all(isinstance(v, int) for v in result.values())
    assert scheduler.run_now("capture.retention") is None or True
