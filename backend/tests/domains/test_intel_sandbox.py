"""Intel sandbox adapter and IOC real-time matcher tests."""
from __future__ import annotations

import hashlib
import json
import shutil
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.core import event_bus, settings, utcnow
from app.models import Alert, AvSignature, DnsRecord, Flow, Ioc, RecoveredFile, TlsSession
from app.domains.intel import matcher, providers as providers_mod, sandbox as sandbox_mod
from app.domains.intel.normalize import normalize_ioc, normalize_hash


@pytest.fixture(autouse=True)
def _cleanup_sandbox_samples():
    """Never leave analysable sample bytes on disk after a test (harmless fixtures only)."""
    yield
    shutil.rmtree(settings.data_dir / "files" / "test-sandbox", ignore_errors=True)


def _make_ioc(db, ioc_type, value, **kw):
    now = utcnow()
    defaults = dict(
        ioc_type=ioc_type,
        value=value,
        normalized_value=normalize_ioc(ioc_type, value),
        threat_type="c2",
        threat_level="malicious",
        confidence=90.0,
        source="manual",
        is_active=True,
        first_seen=now,
        last_seen=now,
    )
    defaults.update(kw)
    ioc = Ioc(**defaults)
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    return ioc


def _make_flow(db, **kw):
    now = utcnow().replace(microsecond=0)
    defaults = dict(
        src_ip="10.0.0.5", src_port=40000, dst_ip="10.0.0.9", dst_port=443,
        protocol="TCP", app_protocol="TLS", direction="outbound",
        start_time=now - timedelta(seconds=10), end_time=now,
        duration_ms=10000.0, packets_fwd=5, packets_rev=5, bytes_fwd=600, bytes_rev=900,
        packets_total=10, bytes_total=1500,
    )
    defaults.update(kw)
    f = Flow(**defaults)
    db.add(f)
    db.commit()
    db.refresh(f)
    return f


def _alerts(db, **filters):
    db.expire_all()
    stmt = select(Alert).where(Alert.alert_type == "ioc_match")
    rows = db.scalars(stmt.order_by(Alert.id)).all()
    out = []
    for a in rows:
        if all(getattr(a, k) == v for k, v in filters.items()):
            out.append(a)
    return out


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

def test_match_flow_by_ip_creates_intel_alert(db_session):
    db = db_session
    ioc = _make_ioc(db, "ip", "203.0.113.10")
    flow = _make_flow(db, dst_ip="203.0.113.10")
    n = matcher.match_flow(db, flow)
    db.commit()
    assert n == 1
    rows = _alerts(db, flow_id=flow.id)
    assert len(rows) == 1
    a = rows[0]
    assert a.source == "intel" and a.engine == "intel"
    assert a.severity == "high"
    assert a.confidence == 90.0
    assert a.ioc_id == ioc.id
    assert a.src_ip == "10.0.0.5" and a.dst_ip == "203.0.113.10"
    assert a.dedup_key == f"ioc:{ioc.id}:flow:{flow.id}"
    assert "dst_ip" in a.evidence["matched_fields"]
    assert a.evidence["ioc"]["value"] == "203.0.113.10"
    db.expire_all()
    ioc2 = db.get(Ioc, ioc.id)
    assert ioc2.hit_count == 1 and ioc2.last_hit_at is not None
    # matched again on another flow -> new alert + hit counter increments
    flow2 = _make_flow(db, dst_ip="203.0.113.10")
    assert matcher.match_flow(db, flow2) == 1
    db.commit()
    assert len(_alerts(db)) == 2
    db.expire_all()
    assert db.get(Ioc, ioc.id).hit_count == 2
    # no IOC -> nothing
    flow3 = _make_flow(db, dst_ip="198.51.100.1")
    assert matcher.match_flow(db, flow3) == 0
    db.commit()


def test_inactive_and_expired_iocs_ignored(db_session):
    db = db_session
    _make_ioc(db, "ip", "203.0.113.20", is_active=False)
    _make_ioc(db, "ip", "203.0.113.21", expires_at=utcnow() - timedelta(minutes=5))
    flow = _make_flow(db, dst_ip="203.0.113.20")
    assert matcher.match_flow(db, flow) == 0
    flow2 = _make_flow(db, dst_ip="203.0.113.21")
    assert matcher.match_flow(db, flow2) == 0
    db.commit()
    assert _alerts(db) == []


def test_match_dns_parent_domain_and_answers(db_session):
    db = db_session
    ioc_dom = _make_ioc(db, "domain", "bad.example.com", threat_type="dga")
    ioc_ip = _make_ioc(db, "ip", "198.51.100.77", threat_level="suspicious", threat_type="c2")
    rec = DnsRecord(
        query_time=utcnow(), src_ip="10.0.0.7", src_port=50000,
        dst_ip="10.0.0.2", dst_port=53, query_name="sub.bad.example.com", query_type="A",
        answers=[{"type": "A", "data": "198.51.100.77", "ttl": 60}],
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    n = matcher.match_dns(db, rec)
    db.commit()
    assert n == 2
    rows = _alerts(db, dns_record_id=rec.id)
    assert len(rows) == 2
    by_ioc = {a.ioc_id: a for a in rows}
    a_dom = by_ioc[ioc_dom.id]
    assert a_dom.severity == "high" and a_dom.src_ip == "10.0.0.7"
    assert "base_domain" in a_dom.evidence["matched_fields"]
    assert a_dom.dedup_key == f"ioc:{ioc_dom.id}:dns_record:{rec.id}"
    a_ip = by_ioc[ioc_ip.id]
    assert a_ip.severity == "medium"
    assert "answers" in a_ip.evidence["matched_fields"]


def test_match_tls_and_file(db_session):
    db = db_session
    ja3 = "eb1d94daa7e0344597e756a1fb6e7054"
    fake_sha = "a" * 64
    ioc_dom = _make_ioc(db, "domain", "evil-c2.test")
    ioc_ja3 = _make_ioc(db, "ja3", ja3)
    ioc_sha = _make_ioc(db, "sha256", fake_sha, threat_type="trojan")
    ioc_host = _make_ioc(db, "domain", "dl.evil.test")
    ioc_ip = _make_ioc(db, "ip", "203.0.113.99")
    sess = TlsSession(
        src_ip="10.0.0.8", src_port=51000, dst_ip="203.0.113.50", dst_port=443,
        sni="c2.evil-c2.test", ja3=ja3, cert_sha256=fake_sha,
    )
    db.add(sess)
    rfile = RecoveredFile(
        filename="payload.exe", storage_path="files/x/payload.exe", sha256=fake_sha,
        source_url="http://dl.evil.test/payload.exe", source_ip="10.0.0.8", dest_ip="203.0.113.99",
    )
    db.add(rfile)
    db.commit()
    db.refresh(sess)
    db.refresh(rfile)
    n_tls = matcher.match_tls(db, sess)
    n_file = matcher.match_file(db, rfile)
    db.commit()
    assert n_tls == 3  # domain parent + ja3 + cert sha256
    tls_rows = _alerts(db, tls_session_id=sess.id)
    assert {a.ioc_id for a in tls_rows} == {ioc_dom.id, ioc_ja3.id, ioc_sha.id}
    assert all(a.asset_id is None for a in tls_rows)
    assert n_file == 3  # sha256 + url host + ip
    file_rows = _alerts(db, file_id=rfile.id)
    assert {a.ioc_id for a in file_rows} == {ioc_sha.id, ioc_host.id, ioc_ip.id}
    assert file_rows[0].src_ip == "10.0.0.8"


def test_event_driven_matching(db_session):
    db = db_session
    ioc = _make_ioc(db, "ip", "203.0.113.111")
    flow = _make_flow(db, dst_ip="203.0.113.111")
    event_bus.emit("flow.created", {"flow_id": flow.id})
    rows = _alerts(db, flow_id=flow.id)
    assert len(rows) == 1 and rows[0].ioc_id == ioc.id
    # inline payload without a persisted flow row still produces an alert via shim
    event_bus.emit("flow.created", {"src_ip": "10.0.0.5", "src_port": 1, "dst_ip": "203.0.113.111", "dst_port": 443})
    db.expire_all()
    inline = db.scalars(select(Alert).where(Alert.alert_type == "ioc_match", Alert.flow_id.is_(None))).all()
    assert len(inline) == 1
    assert inline[0].ioc_id == ioc.id and inline[0].evidence["entity_id"] is None
    # DNS event with wrapped payload
    _make_ioc(db, "domain", "evil-dns.test")
    rec = DnsRecord(query_time=utcnow(), src_ip="10.0.0.7", dst_ip="10.0.0.2", dst_port=53,
                    query_name="www.evil-dns.test", query_type="A")
    db.add(rec)
    db.commit()
    db.refresh(rec)
    event_bus.emit("dns.created", {"dns_record": {"id": rec.id}})
    assert len(_alerts(db, dns_record_id=rec.id)) == 1


# ---------------------------------------------------------------------------
# Sandbox
# ---------------------------------------------------------------------------

def _recovered(db, name, data: bytes, **kw):
    rel = f"files/test-sandbox/{name}"
    path = settings.data_dir / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    defaults = dict(
        filename=name, storage_path=rel, size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(),
        sha1=hashlib.sha1(data).hexdigest(), source_ip="10.0.0.5", dest_ip="10.0.0.9",
        source_url="http://files.example.test/" + name,
    )
    defaults.update(kw)
    rf = RecoveredFile(**defaults)
    db.add(rf)
    db.commit()
    db.refresh(rf)
    return rf, path


def _submit(client, headers, file_id, **body):
    payload = {"file_id": file_id}
    payload.update(body)
    return client.post("/api/v1/intel/sandbox/submissions", json=payload, headers=headers)


# Harmless plain-text fixture (no commands, no script code, no executable structure):
# only embedded reference URLs / IP / domain, with a double-extension file name.
TEXT_SAMPLE = (
    "Quarterly report notes (harmless text fixture for static-analysis tests).\r\n"
    "Reference: http://gate.evil-c2.example.com/gate.php and 203.0.113.5\r\n"
    "Mirror: http://update.evil-beacon.test/beacon\r\n"
).encode("utf-8")


def test_sandbox_local_static_script(client, analyst_headers, viewer_headers, db_session):
    db = db_session
    rf, _path = _recovered(db, "report.txt.ps1", TEXT_SAMPLE)
    r = _submit(client, analyst_headers, rf.id)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["cached"] is False
    assert d["status"] == "completed"
    assert d["engine"] == "local_static"
    assert d["is_simulated"] is False
    assert d["verdict"] in ("suspicious", "malicious")
    assert d["score"] > 0
    assert d["sha256"] == hashlib.sha256(TEXT_SAMPLE).hexdigest()
    assert d["file_id"] == rf.id
    assert d["submission_uid"].startswith("sbx_")
    assert d["completed_at"]
    rep = d["report"]
    assert rep["limitations"] == "静态分析，未执行样本"
    assert rep["engine"] == "local_static" and rep["is_simulated"] is False
    sa = rep["static_analysis"]
    for key in ("file_type", "entropy", "strings_count", "suspicious_strings",
                "embedded_iocs", "heuristics_hits", "av_matches"):
        assert key in sa, key
    assert set(sa["embedded_iocs"]) >= {"ips", "domains", "urls", "hashes"}
    hit_ids = {h["id"] for h in sa["heuristics_hits"]}
    assert "double_extension" in hit_ids and "embedded_network_indicators" in hit_ids
    # builtin AV heuristic signatures may fire on the double-extension flag; content-based markers must not
    assert all(m["match_type"] == "heuristic" for m in sa["av_matches"]), sa["av_matches"]
    assert any("gate.evil-c2.example.com" in u for u in sa["embedded_iocs"]["urls"])
    assert "203.0.113.5" in sa["embedded_iocs"]["ips"]
    assert any("evil" in dom for dom in sa["embedded_iocs"]["domains"])
    ni = d["network_indicators"]
    assert set(ni) == {"ips", "domains", "urls"}
    assert any("gate.php" in u for u in ni["urls"])
    assert isinstance(d["timeline"], list) and len(d["timeline"]) >= 2
    assert all("stage" in t for t in d["timeline"])
    assert any(t["stage"] == "verdict" for t in d["timeline"])

    # cache hit -> 200 with cached True, same submission
    r2 = _submit(client, analyst_headers, rf.id)
    assert r2.status_code == 200, r2.text
    d2 = r2.json()
    assert d2["cached"] is True and d2["id"] == d["id"]
    # force -> new 201
    r3 = _submit(client, analyst_headers, rf.id, force=True)
    assert r3.status_code == 201, r3.text
    assert r3.json()["id"] != d["id"]

    # list & detail
    lst = client.get("/api/v1/intel/sandbox/submissions", headers=viewer_headers)
    assert lst.status_code == 200
    body = lst.json()
    assert body["total"] == 2
    assert all("report" not in it for it in body["items"])
    lst_r = client.get("/api/v1/intel/sandbox/submissions?include=report&file_id=%d&engine=local_static" % rf.id,
                       headers=viewer_headers)
    assert lst_r.json()["total"] == 2
    assert all("report" in it for it in lst_r.json()["items"])
    det = client.get(f"/api/v1/intel/sandbox/submissions/{d['id']}", headers=viewer_headers)
    assert det.status_code == 200 and det.json()["report"]["limitations"] == "静态分析，未执行样本"
    assert client.get("/api/v1/intel/sandbox/submissions/999999", headers=viewer_headers).status_code == 404
    # viewer cannot submit
    assert _submit(client, viewer_headers, rf.id).status_code == 403
    assert client.post("/api/v1/intel/sandbox/submissions", json={"file_id": rf.id}).status_code == 401


def test_sandbox_heuristics_in_memory_and_av_signature(client, analyst_headers, db_session):
    """Heuristic checks operate on synthetic in-memory bytes only (never written to disk)."""
    db = db_session
    zero_hashes = {"sha256": "0" * 64, "sha1": "0" * 40, "md5": "0" * 32}

    # synthetic ELF header + UPX marker, analysed in memory only
    elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 120 + b"UPX!"
    out = sandbox_mod._static_analysis(db, elf, "packed.sample", len(elf), False, zero_hashes)
    hit_ids = {h["id"] for h in out["heuristics_hits"]}
    assert "elf_upx" in hit_ids
    assert out["_verdict"] in ("suspicious", "malicious")
    assert out["category"] == "elf"

    # long base64-alphabet blob (decodes to repeated harmless letters) analysed in memory only
    blob = b"QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo" * 10  # 320 chars, no padding
    obf = sandbox_mod._static_analysis(db, b"note " + blob, "note.txt", len(blob) + 5, False, zero_hashes)
    assert "script_obfuscated" in {h["id"] for h in obf["heuristics_hits"]}

    # AV hash signature match on synthetic bytes -> malicious + unified sandbox alert
    data = bytes(range(256)) + b"\x00\x01\x02\x03" * 40
    rf2, _ = _recovered(db, "sample.bin", data)
    sha = hashlib.sha256(data).hexdigest()
    db.add(AvSignature(
        signature_id="TEST-AV-SANDBOX-1", name="TestSandboxTrojan", malware_family="TestFam",
        description="unit-test signature", severity="critical", enabled=True,
        match_type="hash_sha256", pattern=sha, confidence=0.95,
    ))
    db.commit()
    r2 = _submit(client, analyst_headers, rf2.id)
    assert r2.status_code == 201, r2.text
    d2 = r2.json()
    assert d2["verdict"] == "malicious"
    assert d2["threat_family"] == "TestFam"
    assert d2["report"]["static_analysis"]["av_matches"], d2["report"]
    assert d2["report"]["static_analysis"]["av_matches"][0]["signature_id"] == "TEST-AV-SANDBOX-1"
    dkey = f"sandbox:{sha}:malicious"
    alerts = db.scalars(select(Alert).where(Alert.dedup_key == dkey)).all()
    assert len(alerts) == 1
    a = alerts[0]
    assert a.alert_type == "sandbox_malicious"
    assert a.source == "sandbox" and a.engine == "sandbox"
    assert a.file_id == rf2.id
    assert a.severity in ("high", "critical")
    assert a.confidence == d2["score"]
    assert a.evidence["sha256"] == sha and a.evidence["is_simulated"] is False
    assert a.dedup_key == dkey
    # force re-analysis -> same dedup key merges into one alert
    r3 = _submit(client, analyst_headers, rf2.id, force=True)
    assert r3.status_code == 201
    db.expire_all()
    alerts2 = db.scalars(select(Alert).where(Alert.dedup_key == dkey)).all()
    assert len(alerts2) == 1 and alerts2[0].hit_count == 2


def test_sandbox_simulated_demo_report(client, analyst_headers, db_session):
    db = db_session
    rf, _ = _recovered(db, "demo_note.txt", b"harmless demo text sample for the simulated sandbox engine")
    r = _submit(client, analyst_headers, rf.id, engine="simulated")
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["engine"] == "simulated"
    assert d["is_simulated"] is True
    assert d["verdict"] == "malicious"
    assert 80 <= d["score"] <= 100
    assert d["threat_family"]
    rep = d["report"]
    assert rep["engine"] == "simulated" and rep["is_simulated"] is True
    assert "模拟" in rep["limitations"]
    assert rep["behavior"]["processes"]
    assert rep["behavior"]["network"]
    assert d["network_indicators"]["ips"] and d["network_indicators"]["domains"]
    assert d["timeline"]
    # deterministic report for same sample
    r2 = _submit(client, analyst_headers, rf.id, engine="simulated", force=True)
    d2 = r2.json()
    assert d2["score"] == d["score"] and d2["threat_family"] == d["threat_family"]
    assert d2["report"]["behavior"] == rep["behavior"]
    dkey = f"sandbox:{d['sha256']}:malicious"
    db.expire_all()
    alerts = db.scalars(select(Alert).where(Alert.dedup_key == dkey)).all()
    assert len(alerts) == 1, alerts
    a = alerts[0]
    assert a.alert_type == "sandbox_malicious"
    assert a.evidence["is_simulated"] is True
    assert "模拟" in a.description
    assert "simulated" in a.tags
    # list filter is_simulated
    lst = client.get("/api/v1/intel/sandbox/submissions?is_simulated=true&verdict=malicious&engine=simulated",
                     headers=analyst_headers).json()
    assert lst["total"] == 2


def test_sandbox_remote_api(client, analyst_headers, monkeypatch, db_session):
    db = db_session
    rf, _ = _recovered(db, "remote.bin", b"remote-analysed-sample-" + b"Q" * 200)
    monkeypatch.delenv("NDR_SANDBOX_API_URL", raising=False)
    monkeypatch.delenv("NDR_REMOTE_SANDBOX_URL", raising=False)
    r = _submit(client, analyst_headers, rf.id, engine="remote_api")
    assert r.status_code == 422, r.text
    assert r.json()["error"]["details"]["reason"] == "remote_sandbox_not_configured"

    calls = []

    def fake(method, url, *, headers=None, params=None, json_body=None, form_body=None, timeout=10.0):
        calls.append({"method": method, "url": url, "headers": headers, "json": json_body, "timeout": timeout})
        return 200, {
            "verdict": "malicious",
            "score": 88,
            "threat_family": "RemoteFam",
            "summary": "remote sandbox says bad",
            "static_analysis": {"file_type": "PE"},
            "network_indicators": {"ips": ["203.0.113.200"], "domains": ["remote-c2.test"], "urls": ["http://remote-c2.test/x"]},
            "timeline": [{"stage": "remote_submit", "message": "submitted"}],
            "behavior": {"processes": ["x.exe"]},
        }

    monkeypatch.setenv("NDR_SANDBOX_API_URL", "https://remote-sandbox.test/api/v1/submit")
    monkeypatch.setenv("NDR_SANDBOX_API_KEY", "rk-123")
    monkeypatch.setattr(providers_mod, "http_request", fake)
    r2 = _submit(client, analyst_headers, rf.id, engine="remote_api")
    assert r2.status_code == 201, r2.text
    d = r2.json()
    assert d["status"] == "completed"
    assert d["engine"] == "remote_api" and d["is_simulated"] is False
    assert d["verdict"] == "malicious" and d["score"] == 88.0
    assert d["threat_family"] == "RemoteFam"
    assert d["report"]["remote"]["verdict"] == "malicious"
    assert d["report"]["is_simulated"] is False
    assert "203.0.113.200" in d["network_indicators"]["ips"]
    assert d["timeline"] and d["timeline"][0]["stage"] == "remote_submit"
    assert len(calls) == 1
    c = calls[0]
    assert c["method"] == "POST" and c["url"] == "https://remote-sandbox.test/api/v1/submit"
    assert c["headers"]["Authorization"] == "Bearer rk-123"
    assert c["json"]["sha256"] == d["sha256"] and c["json"]["filename"] == "remote.bin"
    assert "content" not in c["json"] and "bytes" not in c["json"]
    alerts = db.scalars(select(Alert).where(Alert.dedup_key == f"sandbox:{d['sha256']}:malicious")).all()
    assert len(alerts) == 1 and alerts[0].evidence["engine"] == "remote_api"

    # remote failure -> submission recorded as failed, no alert, still 201
    def failing(*a, **kw):
        return 503, {"error": "down"}

    rf2, _ = _recovered(db, "remote2.bin", b"another-remote-sample-" + b"W" * 120)
    monkeypatch.setattr(providers_mod, "http_request", failing)
    r3 = _submit(client, analyst_headers, rf2.id, engine="remote_api")
    assert r3.status_code == 201, r3.text
    d3 = r3.json()
    assert d3["status"] == "failed"
    assert d3["verdict"] == "unknown"
    assert d3["report"]["error"]
    db.expire_all()
    assert db.scalars(select(Alert).where(Alert.dedup_key == f"sandbox:{d3['sha256']}:malicious")).all() == []


def test_sandbox_file_unavailable_and_validation(client, analyst_headers, db_session):
    db = db_session
    r = _submit(client, analyst_headers, 987654)
    assert r.status_code == 409, r.text
    err = r.json()["error"]
    assert err["code"] == "FILE_UNAVAILABLE"
    assert err["details"]["reason"] == "file_unavailable"
    # record exists but file on disk is gone
    rf = RecoveredFile(filename="ghost.bin", storage_path="files/test-sandbox/does-not-exist.bin", sha256="c" * 64)
    db.add(rf)
    db.commit()
    db.refresh(rf)
    r2 = _submit(client, analyst_headers, rf.id)
    assert r2.status_code == 409 and r2.json()["error"]["details"]["file_id"] == rf.id
    # bad engine
    rf3, _ = _recovered(db, "ok.bin", b"hello " * 50)
    r3 = _submit(client, analyst_headers, rf3.id, engine="cloud_magic")
    assert r3.status_code == 422

def test_sandbox_dynamic_disabled_and_default_engine_never_sends_remote(
    client, analyst_headers, viewer_headers, db_session, monkeypatch
):
    """t9: configured remote endpoint must not imply dynamic capability or auto-upload."""
    monkeypatch.setenv("NDR_SANDBOX_API_URL", "https://sandbox.invalid/t9-metadata-only")
    monkeypatch.setenv("NDR_SANDBOX_API_KEY", "unit-test-not-a-real-key")
    outbound = []

    def unexpected(*args, **kwargs):
        outbound.append((args, kwargs))
        raise AssertionError("local_static/simulated must not use the remote sandbox seam")

    monkeypatch.setattr(providers_mod, "http_request", unexpected)

    info = client.get("/api/v1/system/info", headers=viewer_headers)
    assert info.status_code == 200, info.text
    assert info.json()["features"]["sandbox_dynamic"] is False

    db = db_session
    rf, _ = _recovered(db, "t9-local-static.txt", TEXT_SAMPLE)
    local = _submit(client, analyst_headers, rf.id)
    assert local.status_code == 201, local.text
    ld = local.json()
    assert ld["engine"] == "local_static" and ld["is_simulated"] is False
    assert ld["report"]["engine"] == "local_static"
    assert ld["report"]["limitations"] == "静态分析，未执行样本"
    assert "样本未被实际执行" in ld["report"]["summary"]
    assert outbound == []

    sim = _submit(client, analyst_headers, rf.id, engine="simulated", force=True)
    assert sim.status_code == 201, sim.text
    sd = sim.json()
    assert sd["engine"] == "simulated" and sd["is_simulated"] is True
    assert sd["report"]["is_simulated"] is True
    assert "未执行任何样本" in sd["report"]["limitations"]
    assert outbound == []


def test_remote_api_sends_metadata_allowlist_only(
    client, analyst_headers, monkeypatch, db_session
):
    """t9: remote mode is explicit and sends only the five metadata fields, never sample bytes."""
    monkeypatch.setenv("NDR_SANDBOX_API_URL", "https://sandbox.invalid/t9-metadata-only")
    monkeypatch.delenv("NDR_REMOTE_SANDBOX_URL", raising=False)
    monkeypatch.setenv("NDR_SANDBOX_API_KEY", "unit-test-not-a-real-key")
    sample = (
        b"T9_SAMPLE_ONLY_MARKER_7f22b6c1\n"
        b"this harmless body must never be serialized into an outbound metadata request\n"
        + bytes(range(256))
    )
    rf, _ = _recovered(db_session, "t9-metadata-only.bin", sample)
    seen = []

    def fake(method, url, **kwargs):
        seen.append((method, url, kwargs))
        return 200, {"verdict": "clean", "score": 0, "summary": "local stub reply"}

    monkeypatch.setattr(providers_mod, "http_request", fake)
    r = _submit(client, analyst_headers, rf.id, engine="remote_api", force=True)
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["engine"] == "remote_api" and d["is_simulated"] is False
    assert d["report"]["engine"] == "remote_api"
    assert "未在本地上传或执行样本" in d["report"]["limitations"]
    assert len(seen) == 1
    method, url, call = seen[0]
    assert method == "POST" and url == "https://sandbox.invalid/t9-metadata-only"
    assert set(call) == {"headers", "json_body", "timeout"}
    payload = call["json_body"]
    assert payload == {
        "sha256": hashlib.sha256(sample).hexdigest(),
        "md5": hashlib.md5(sample).hexdigest(),
        "sha1": hashlib.sha1(sample).hexdigest(),
        "filename": "t9-metadata-only.bin",
        "file_size": len(sample),
    }
    assert set(payload) == {"sha256", "md5", "sha1", "filename", "file_size"}
    assert not any(k in payload for k in ("content", "bytes", "data", "file"))
    # The sample bytes and unique marker never appear anywhere in the outbound call.
    serialized = json.dumps(call, ensure_ascii=False, sort_keys=True, default=str)
    assert "T9_SAMPLE_ONLY_MARKER_7f22b6c1" not in serialized
    assert "T9_SAMPLE_ONLY_MARKER" not in serialized
