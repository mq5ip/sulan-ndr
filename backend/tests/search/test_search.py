"""Unified retro-search: keyword/modifiers, structured filters, scopes, pagination, cursor, facets, export, RBAC."""
from __future__ import annotations

from datetime import timedelta

from app.core import to_iso, utcnow
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.auth import AuditLog
from app.models.intel import Ioc
from app.models.log import LogEntry
from app.models.traffic import DnsRecord, Flow, RecoveredFile, TlsSession

API = "/api/v1/search"


def _seed(db):
    now = utcnow()
    a1 = Asset(ip="10.1.0.10", hostname="web-01", is_internal=True, status="confirmed",
               first_seen=now, last_seen=now)
    a2 = Asset(ip="10.1.0.20", hostname="pc-02", is_internal=True, status="confirmed",
               first_seen=now, last_seen=now)
    db.add_all([a1, a2])
    db.flush()
    f1 = Flow(flow_key="k1", src_ip="10.1.0.10", src_port=50000, dst_ip="93.184.216.34", dst_port=443,
              protocol="TCP", app_protocol="TLS", direction="outbound",
              start_time=now - timedelta(hours=1), end_time=now - timedelta(hours=1) + timedelta(seconds=5),
              duration_ms=5000, bytes_total=5000, packets_total=10, src_asset_id=a1.id,
              risk_score=70.0, alert_count=2, http=None,
              meta={"sni": "api.example.com", "domain": "api.example.com"})
    f2 = Flow(flow_key="k2", src_ip="10.1.0.20", src_port=50001, dst_ip="10.1.0.30", dst_port=8080,
              protocol="TCP", app_protocol="HTTP", direction="internal",
              start_time=now - timedelta(hours=2), end_time=now - timedelta(hours=2) + timedelta(seconds=2),
              bytes_total=1200, packets_total=5, src_asset_id=a2.id, risk_score=10.0,
              http={"host": "intranet.local", "uri": "/login", "method": "POST",
                    "status_code": 200, "user_agent": "curl/8"})
    f3 = Flow(flow_key="k3", src_ip="8.8.8.8", src_port=53, dst_ip="10.1.0.10", dst_port=5353,
              protocol="UDP", app_protocol="DNS", direction="inbound",
              start_time=now - timedelta(hours=70), end_time=now - timedelta(hours=70) + timedelta(seconds=1),
              bytes_total=300, packets_total=2, dst_asset_id=a1.id)
    f4 = Flow(flow_key="k4", src_ip="10.1.0.10", src_port=50002, dst_ip="10.1.0.40", dst_port=445,
              protocol="TCP", app_protocol="SMB", direction="internal",
              start_time=now - timedelta(minutes=30), end_time=now - timedelta(minutes=30) + timedelta(seconds=3),
              bytes_total=120000, packets_total=100, src_asset_id=a1.id, risk_score=20.0)
    db.add_all([f1, f2, f3, f4])
    db.flush()
    d1 = DnsRecord(query_time=now - timedelta(hours=1), src_ip="10.1.0.10", src_port=53000,
                   dst_ip="10.1.0.2", dst_port=53, query_name="evil-c2.example.com", query_type="TXT",
                   response_code="0", answers=["1.2.3.4"], threat_flags=["suspicious_txt"])
    d2 = DnsRecord(query_time=now - timedelta(hours=2), src_ip="10.1.0.10", src_port=53001,
                   dst_ip="10.1.0.2", dst_port=53, query_name="normal.example.com", query_type="A",
                   response_code="0", answers=["93.184.216.34"], threat_flags=[])
    d3 = DnsRecord(query_time=now - timedelta(minutes=30), src_ip="10.1.0.20", src_port=53002,
                   dst_ip="10.1.0.2", dst_port=53, query_name="nxdomain.example.org", query_type="A",
                   response_code="3", answers=[], threat_flags=[])
    db.add_all([d1, d2, d3])
    t1 = TlsSession(flow_id=f1.id, src_ip="10.1.0.10", src_port=50000, dst_ip="93.184.216.34", dst_port=443,
                    sni="api.example.com", tls_version="TLSv1.2",
                    cipher_suite="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", ja3="abcd1234abcd1234", ja3s="s1",
                    ja4="t13d1516h2", cert_subject="CN=api.example.com", cert_issuer="CN=Example CA",
                    cert_is_self_signed=True, handshake_time=now - timedelta(hours=1),
                    client_bytes=500, server_bytes=4500, risk_flags=["self_signed"])
    t2 = TlsSession(src_ip="10.1.0.20", src_port=50001, dst_ip="151.101.1.1", dst_port=443,
                    sni="login.example.net", ja3="ffff0000ffff0000", ja3s="s2",
                    handshake_time=now - timedelta(hours=2), client_bytes=300, server_bytes=700,
                    risk_flags=[])
    db.add_all([t1, t2])
    rf1 = RecoveredFile(flow_id=f2.id, filename="invoice.pdf", storage_path="files/quarantine/aa/invoice.pdf",
                        size_bytes=9999, md5="b" * 32, sha1="c" * 40, sha256="a" * 64,
                        mime_type="application/pdf", file_type="pdf", extension="pdf",
                        source_protocol="HTTP", direction="download",
                        source_url="http://intranet.local/login/invoice.pdf",
                        source_ip="10.1.0.20", dest_ip="10.1.0.30", av_verdict="malicious",
                        first_seen=now - timedelta(hours=2))
    rf2 = RecoveredFile(flow_id=None, filename="notes.txt", storage_path="files/quarantine/dd/notes.txt",
                        size_bytes=100, md5="e" * 32, sha1="f" * 40, sha256="d" * 64,
                        mime_type="text/plain", file_type="text", extension="txt",
                        source_protocol="SMTP", direction="download", av_verdict="clean",
                        first_seen=now - timedelta(minutes=30))
    db.add_all([rf1, rf2])
    l1 = LogEntry(source_name="fw-01", received_at=now - timedelta(hours=1),
                  event_time=now - timedelta(hours=1), host="web-01", device="firewall",
                  vendor="Huawei", product="USG", severity="high", level_raw="high",
                  src_ip="10.1.0.10", dst_ip="10.1.0.20", user_name="alice", action="deny",
                  log_type="auth", message="Failed password for alice from 10.1.0.10",
                  raw="raw failed password alice", parse_status="ok", format="syslog", src_asset_id=a1.id)
    l2 = LogEntry(source_name="fw-01", received_at=now - timedelta(hours=2),
                  event_time=now - timedelta(hours=2), host="app-02", severity="info",
                  message="heartbeat ok", raw="heartbeat ok", parse_status="ok", format="json",
                  log_type="system", action="allow")
    l3 = LogEntry(source_name="ids-01", received_at=now - timedelta(hours=100),
                  event_time=now - timedelta(hours=100), host="ids-01", severity="low",
                  message="old auth alice event", raw="old event", parse_status="ok", format="syslog",
                  user_name="alice", log_type="auth")
    db.add_all([l1, l2, l3])
    al1 = Alert(alert_uid="uid-alert-1", title="Port scan detected",
                description="nmap scan against 10.1.0.20", severity="critical", status="new",
                alert_type="scan", source="ids", engine="signature", rule_id="R-001",
                src_ip="10.1.0.10", dst_ip="10.1.0.20", asset_id=a1.id, flow_id=f4.id,
                first_seen=now - timedelta(hours=2), last_seen=now - timedelta(hours=2),
                evidence={"detail": "x"})
    al2 = Alert(alert_uid="uid-alert-2", title="Brute force login", description="many failed logins",
                severity="high", status="resolved", alert_type="brute_force", source="siem",
                rule_id="R-002", src_ip="10.1.0.20", dst_ip="10.1.0.30",
                first_seen=now - timedelta(hours=1), last_seen=now - timedelta(minutes=50))
    al3 = Alert(alert_uid="uid-alert-3", title="Old beacon", description="old c2 beacon",
                severity="low", status="closed", alert_type="beacon", source="ndr", rule_id="R-003",
                src_ip="10.1.0.10", dst_ip="1.2.3.4",
                first_seen=now - timedelta(hours=100), last_seen=now - timedelta(hours=100))
    db.add_all([al1, al2, al3])
    i1 = Ioc(ioc_type="ip", value="1.2.3.4", normalized_value="1.2.3.4", threat_type="c2",
             threat_level="high", confidence=80, source="feed", description="C2 server",
             first_seen=now - timedelta(days=20), last_seen=now - timedelta(days=10),
             is_active=True, hit_count=3, last_hit_at=now - timedelta(hours=70))
    i2 = Ioc(ioc_type="domain", value="Evil-C2.example.com", normalized_value="evil-c2.example.com",
             threat_type="c2", threat_level="medium", confidence=60, source="feed2",
             description="C2 domain", first_seen=now - timedelta(days=5),
             last_seen=now - timedelta(hours=2), is_active=True)
    db.add_all([i1, i2])
    db.commit()
    return {
        "now": now, "a1": a1.id, "a2": a2.id, "f2": f2.id,
        "flow_old_start": to_iso(now - timedelta(days=5)),
        "flow_old_end": to_iso(now + timedelta(minutes=1)),
    }


def _get(client, headers, **params):
    return client.get(API, params=params, headers=headers)


def test_keyword_and_modifiers(client, db_session, viewer_headers):
    _seed(db_session)
    # plain keyword
    r = _get(client, viewer_headers, scope="dns", q="evil")
    assert r.status_code == 200, r.text
    assert [i["query_name"] for i in r.json()["items"]] == ["evil-c2.example.com"]
    # multi-word AND
    r = _get(client, viewer_headers, scope="dns", q="evil c2")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="dns", q="evil normal")
    assert r.json()["total"] == 0
    # ip: modifier on flows
    r = _get(client, viewer_headers, scope="flows", q="ip:10.1.0.10")
    assert r.json()["total"] == 2
    # domain: on dns
    r = _get(client, viewer_headers, scope="dns", q="domain:evil-c2.example.com")
    assert r.json()["total"] == 1
    # hash: on files
    r = _get(client, viewer_headers, scope="files", q="hash:" + "a" * 64)
    assert [i["filename"] for i in r.json()["items"]] == ["invoice.pdf"]
    # file: on files
    r = _get(client, viewer_headers, scope="files", q="file:invoice")
    assert r.json()["total"] == 1
    # user: on logs
    r = _get(client, viewer_headers, scope="logs", q="user:alice")
    assert r.json()["total"] == 1
    # unknown modifier is treated as literal text
    r = _get(client, viewer_headers, scope="alerts", q="title:scan")
    assert r.json()["total"] == 0
    # http field keyword on flows
    r = _get(client, viewer_headers, scope="flows", q="curl/8")
    assert r.json()["total"] == 1
    assert r.json()["items"][0]["flow_key"] == "k2"


def test_structured_filters(client, db_session, viewer_headers):
    meta = _seed(db_session)
    a1 = meta["a1"]
    wide = {"start": meta["flow_old_start"], "end": meta["flow_old_end"]}
    # --- flows ---
    assert _get(client, viewer_headers, scope="flows", port=8080).json()["total"] == 1
    r = _get(client, viewer_headers, scope="flows", app_protocol="http")
    assert r.json()["total"] == 1 and r.json()["items"][0]["flow_key"] == "k2"
    assert _get(client, viewer_headers, scope="flows", protocol="udp").json()["total"] == 0
    assert _get(client, viewer_headers, scope="flows", protocol="udp", **wide).json()["total"] == 1
    r = _get(client, viewer_headers, scope="flows", asset_id=a1)
    assert {i["flow_key"] for i in r.json()["items"]} == {"k1", "k4"}
    r = _get(client, viewer_headers, scope="flows", has_file="true")
    assert [i["flow_key"] for i in r.json()["items"]] == ["k2"]
    r = _get(client, viewer_headers, scope="flows", has_file="false")
    assert {i["flow_key"] for i in r.json()["items"]} == {"k1", "k4"}
    r = _get(client, viewer_headers, scope="flows", min_bytes=100000)
    assert [i["flow_key"] for i in r.json()["items"]] == ["k4"]
    assert _get(client, viewer_headers, scope="flows", max_bytes=400).json()["total"] == 0
    r = _get(client, viewer_headers, scope="flows", max_bytes=400, **wide)
    assert [i["flow_key"] for i in r.json()["items"]] == ["k3"]
    r = _get(client, viewer_headers, scope="flows", src_ip="10.1.0.10", dst_ip="93.184.216.34")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="flows", ip="10.1.0.10")
    assert {i["flow_key"] for i in r.json()["items"]} == {"k1", "k4"}
    # --- alerts ---
    r = _get(client, viewer_headers, scope="alerts", severity="critical")
    assert [i["alert_uid"] for i in r.json()["items"]] == ["uid-alert-1"]
    r = _get(client, viewer_headers, scope="alerts", status="resolved")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="alerts", alert_type="brute_force")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="alerts", source="siem")
    assert r.json()["total"] == 1
    # --- dns ---
    r = _get(client, viewer_headers, scope="dns", query_type="TXT")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="dns", dns_rcode="NXDOMAIN")
    assert [i["query_name"] for i in r.json()["items"]] == ["nxdomain.example.org"]
    r = _get(client, viewer_headers, scope="dns", src_ip="10.1.0.10")
    assert r.json()["total"] == 2
    # --- tls ---
    r = _get(client, viewer_headers, scope="tls", sni="api.example")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="tls", ja3="abcd")
    assert r.json()["total"] == 1
    # --- files ---
    assert _get(client, viewer_headers, scope="files", filename="invoice").json()["total"] == 1
    assert _get(client, viewer_headers, scope="files", mime_type="application/pdf").json()["total"] == 1
    assert _get(client, viewer_headers, scope="files", file_type="pdf").json()["total"] == 1
    assert _get(client, viewer_headers, scope="files", severity="malicious").json()["total"] == 1
    # --- logs ---
    r = _get(client, viewer_headers, scope="logs", user_name="alice")
    assert r.json()["total"] == 1
    assert _get(client, viewer_headers, scope="logs", host="web-01").json()["total"] == 1
    assert _get(client, viewer_headers, scope="logs", log_type="auth").json()["total"] == 1
    r = _get(client, viewer_headers, scope="logs", q="Failed password")
    assert r.json()["total"] == 1
    r = _get(client, viewer_headers, scope="logs", user_name="alice", **wide)
    assert r.json()["total"] == 2
    # --- iocs ---
    assert _get(client, viewer_headers, scope="iocs", ioc_type="domain").json()["total"] == 1
    assert _get(client, viewer_headers, scope="iocs", threat_type="c2").json()["total"] == 2
    r = _get(client, viewer_headers, scope="iocs", severity="high")
    assert [i["value"] for i in r.json()["items"]] == ["1.2.3.4"]


def test_scope_all_groups_and_totals(client, db_session, viewer_headers):
    meta = _seed(db_session)
    wide = {"start": meta["flow_old_start"], "end": meta["flow_old_end"]}
    r = _get(client, viewer_headers, per_group=2, **wide)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scope"] == "all"
    assert body["degraded"] is False
    groups = body["groups"]
    assert set(groups) == {"flows", "dns", "tls", "files", "logs", "alerts", "iocs"}
    expected = {"flows": 4, "dns": 3, "tls": 2, "files": 2, "logs": 3, "alerts": 3, "iocs": 2}
    for name, total in expected.items():
        assert groups[name]["total"] == total, name
        assert len(groups[name]["items"]) <= 2
    assert body["total"] == sum(expected.values())
    assert {"query", "start", "end", "took_ms"} <= set(body)
    # single-item summaries are shaped per group
    r = _get(client, viewer_headers, scope="flows", **wide)
    flow = r.json()["items"][0]
    assert {"id", "flow_key", "src_ip", "dst_ip", "src_port", "dst_port", "protocol",
            "app_protocol", "start_time", "packets_total", "bytes_total", "risk_score",
            "alert_count", "http", "metadata"} <= set(flow)
    assert flow["metadata"] is None or isinstance(flow["metadata"], dict)
    r = _get(client, viewer_headers, scope="files", **wide)
    for item in r.json()["items"]:
        assert "storage_path" not in item and "sha256" in item
    r = _get(client, viewer_headers, scope="alerts", **wide)
    for item in r.json()["items"]:
        assert "evidence" not in item and item["alert_uid"]
    r = _get(client, viewer_headers, scope="logs", **wide)
    for item in r.json()["items"]:
        assert {"id", "source_id", "source_name", "event_time", "host", "severity",
                "message", "parse_status", "format"} <= set(item)
    # time window does not restrict iocs
    narrow = {"start": to_iso(meta["now"] - timedelta(minutes=5)), "end": to_iso(meta["now"])}
    r = _get(client, viewer_headers, scope="iocs", **narrow)
    assert r.json()["total"] == 2
    r = _get(client, viewer_headers, **narrow)
    assert r.json()["groups"]["iocs"]["total"] == 2
    assert r.json()["groups"]["flows"]["total"] == 0


def test_single_scope_pagination_sort_and_cursor(client, db_session, viewer_headers, analyst_headers):
    meta = _seed(db_session)
    wide = {"start": meta["flow_old_start"], "end": meta["flow_old_end"]}
    # pagination: newest first by default
    r = _get(client, viewer_headers, scope="alerts", page=1, page_size=1)
    body = r.json()
    assert body["total"] == 2 and body["pages"] == 2 and body["page"] == 1 and body["page_size"] == 1
    assert [i["alert_uid"] for i in body["items"]] == ["uid-alert-2"]
    assert body["next_cursor"] and body["prev_cursor"] is None
    cursor = body["next_cursor"]
    r = _get(client, viewer_headers, scope="alerts", page=1, page_size=1, cursor=cursor)
    body2 = r.json()
    assert [i["alert_uid"] for i in body2["items"]] == ["uid-alert-1"]
    assert body2["next_cursor"] is None and body2["prev_cursor"]
    assert body2["page"] == 2
    # invalid cursor -> 422
    r = _get(client, viewer_headers, scope="alerts", cursor="not-a-cursor")
    assert r.status_code == 422
    # sort by severity desc
    r = _get(client, viewer_headers, scope="alerts", sort="-severity")
    assert [i["alert_uid"] for i in r.json()["items"]] == ["uid-alert-1", "uid-alert-2"]
    # flows: default time desc, bytes desc, risk score desc
    r = _get(client, viewer_headers, scope="flows")
    assert [i["flow_key"] for i in r.json()["items"]] == ["k4", "k1", "k2"]
    r = _get(client, viewer_headers, scope="flows", sort="-bytes", **wide)
    assert r.json()["items"][0]["flow_key"] == "k4"
    r = _get(client, viewer_headers, scope="flows", sort="-bytes", **wide)
    assert [i["flow_key"] for i in r.json()["items"]] == ["k4", "k1", "k2", "k3"]
    r = _get(client, viewer_headers, scope="flows", sort="-risk_score")
    assert r.json()["items"][0]["flow_key"] == "k1"
    # unsupported sort falls back to time without error
    r = _get(client, viewer_headers, scope="logs", sort="-bogus")
    assert r.status_code == 200 and r.json()["total"] == 2
    # page_size > 200 rejected
    assert _get(client, viewer_headers, scope="flows", page_size=201).status_code == 422
    # comma scopes behave like all restricted to those groups
    r = _get(client, viewer_headers, scope="flows,dns", per_group=1)
    body = r.json()
    assert body["scope"] == "flows,dns"
    assert set(body["groups"]) == {"flows", "dns"}
    assert all(len(g["items"]) <= 1 for g in body["groups"].values())
    # analyst & admin can read too
    assert _get(client, analyst_headers, scope="flows").status_code == 200


def test_validation_and_rbac(client, db_session, viewer_headers, analyst_headers):
    meta = _seed(db_session)
    now = meta["now"]
    # start >= end
    r = _get(client, viewer_headers, scope="flows",
             start=to_iso(now), end=to_iso(now - timedelta(hours=1)))
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "VALIDATION_ERROR"
    # time range > 90 days
    r = _get(client, viewer_headers, scope="flows",
             start=to_iso(now - timedelta(days=200)), end=to_iso(now))
    assert r.status_code == 422
    assert r.json()["error"]["details"]["reason"] == "time_range_too_large"
    # unknown scope
    r = _get(client, viewer_headers, scope="bogus")
    assert r.status_code == 422
    # q too long
    r = _get(client, viewer_headers, scope="flows", q="x" * 201)
    assert r.status_code == 422
    # unauthenticated
    r = client.get(API, params={"scope": "flows"})
    assert r.status_code == 401
    # viewer may search
    assert _get(client, viewer_headers, scope="flows").status_code == 200
    # scope all with empty q returns everything matching structural filters only
    r = _get(client, viewer_headers, scope="flows", q="")
    assert r.status_code == 200 and r.json()["total"] == 3


def test_degraded_group_is_reported(client, db_session, viewer_headers, monkeypatch):
    from app.domains.search import service as search_service

    _seed(db_session)
    real = search_service.serialize_item

    def boom(scope, row):
        if scope == "iocs":
            raise RuntimeError("ioc backend exploded")
        return real(scope, row)

    monkeypatch.setattr(search_service, "serialize_item", boom)
    r = _get(client, viewer_headers, scope="all")
    assert r.status_code == 200
    body = r.json()
    assert body["degraded"] is True
    assert body["groups"]["iocs"]["total"] == 0
    assert body["groups"]["iocs"]["items"] == []
    assert body["groups"]["iocs"].get("error")
    assert body["groups"]["flows"]["total"] == 3
    assert body["total"] == 3 + 3 + 2 + 2 + 2 + 2


def test_facets(client, db_session, viewer_headers):
    meta = _seed(db_session)
    wide = {"start": meta["flow_old_start"], "end": meta["flow_old_end"]}
    r = client.get(API + "/facets", params={"scope": "flows", **wide}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scope"] == "flows" and body["degraded"] is False
    f = body["facets"]["flows"]
    assert {"app_protocol": [{"value": "TLS", "count": 1}], "dst_port": [{"value": "443", "count": 1}]}
    app_map = {x["value"]: x["count"] for x in f["app_protocol"]}
    assert app_map["TLS"] == 1 and app_map["HTTP"] == 1 and app_map["SMB"] == 1 and app_map["DNS"] == 1
    src_map = {x["value"]: x["count"] for x in f["src_ip"]}
    assert src_map["10.1.0.10"] == 2
    # keyword filter narrows facets
    r = client.get(API + "/facets", params={"scope": "alerts", "q": "brute"}, headers=viewer_headers)
    body = r.json()
    sev = {x["value"]: x["count"] for x in body["facets"]["alerts"]["severity"]}
    assert sev == {"high": 1}
    # all scopes
    r = client.get(API + "/facets", params={"scope": "all"}, headers=viewer_headers)
    body = r.json()
    assert body["scope"] == "all"
    assert set(body["facets"]) == {"flows", "dns", "tls", "files", "logs", "alerts", "iocs"}
    dns_qt = {x["value"]: x["count"] for x in body["facets"]["dns"]["query_type"]}
    assert dns_qt.get("TXT") == 1
    # invalid scope
    r = client.get(API + "/facets", params={"scope": "bogus"}, headers=viewer_headers)
    assert r.status_code == 422
    assert client.get(API + "/facets", params={"scope": "flows"}).status_code == 401


def test_export_csv(client, db_session, viewer_headers, analyst_headers):
    meta = _seed(db_session)
    r = client.get(API + "/export", params={"scope": "alerts"}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("text/csv")
    assert "attachment" in r.headers["content-disposition"]
    assert r.headers["x-export-rows"] == "2"
    lines = [ln for ln in r.text.splitlines() if ln]
    assert lines[0].split(",")[0] == "id"
    assert "title" in lines[0].split(",")
    joined = r.text
    assert "Port scan detected" in joined and "Brute force login" in joined
    assert "Old beacon" not in joined
    # keyword-narrowed export
    r = client.get(API + "/export", params={"scope": "flows", "q": "ip:10.1.0.10"},
                   headers=viewer_headers)
    assert r.headers["x-export-rows"] == "2"
    assert "k1" in r.text and "k4" in r.text and "k2" not in r.text
    # scope must be a single group
    r = client.get(API + "/export", params={"scope": "all"}, headers=viewer_headers)
    assert r.status_code == 422
    # audit written
    db_session.expire_all()
    rows = db_session.query(AuditLog).filter(AuditLog.action == "search.export").all()
    assert len(rows) == 2
    assert rows[0].resource_type == "search"
    # unauthenticated
    assert client.get(API + "/export", params={"scope": "alerts"}).status_code == 401
    # formula-injection neutralisation helper
    from app.domains.search.service import _safe_csv_cell
    assert _safe_csv_cell("=cmd|'/C calc'") == "'=cmd|'/C calc'"
    assert _safe_csv_cell("plain") == "plain"
    assert _safe_csv_cell(5) == 5
