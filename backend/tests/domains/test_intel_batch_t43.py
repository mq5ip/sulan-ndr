"""t43: batch row/IOC prefetch equivalence and SQL-roundtrip regressions."""
from __future__ import annotations

import threading
from datetime import timedelta

from sqlalchemy import event, select

from app.core import utcnow
from app.core.db import SessionLocal, engine
from app.domains.intel import matcher
from app.domains.intel.normalize import normalize_ioc
from app.models import Alert, DnsRecord, Flow, Ioc, RecoveredFile, TlsSession


def _ioc(db, ioc_type: str, value: str, **kw) -> Ioc:
    defaults = dict(
        ioc_type=ioc_type,
        value=value,
        normalized_value=normalize_ioc(ioc_type, value),
        threat_type="c2",
        threat_level="malicious",
        confidence=90.0,
        source="t43-batch-test",
        is_active=True,
    )
    defaults.update(kw)
    row = Ioc(**defaults)
    db.add(row)
    return row


def _flow(db, *, src: str, dst: str, port: int = 443) -> Flow:
    now = utcnow().replace(microsecond=0)
    row = Flow(
        src_ip=src, src_port=40000 + port, dst_ip=dst, dst_port=port,
        protocol="TCP", app_protocol="TLS", direction="outbound",
        start_time=now - timedelta(seconds=10), end_time=now,
        duration_ms=10000.0, packets_fwd=5, packets_rev=5,
        bytes_fwd=600, bytes_rev=900, packets_total=10, bytes_total=1500,
        http={"uri": "/must-not-be-loaded-by-batch"}, meta={"benchmark": "t43-private-columns"},
    )
    db.add(row)
    db.commit()
    return row


def _flow_event(flow_id: int) -> dict:
    return {"type": "flow.created", "data": {"flow_id": flow_id}}


def _read_alerts(db) -> list[Alert]:
    db.expire_all()
    return list(db.scalars(select(Alert).where(Alert.source == "intel").order_by(Alert.id)).all())


def _read_ioc(db, ioc_id: int) -> Ioc:
    db.expire_all()
    row = db.get(Ioc, ioc_id)
    assert row is not None
    return row


def test_batch_prefetch_sql_order_and_inline_fallback(clean_db):
    """One flow SELECT and one observed-type IOC SELECT serve a whole mixed batch."""
    now = utcnow()
    with SessionLocal() as db:
        ioc_a = _ioc(db, "ip", "203.0.113.10")
        ioc_b = _ioc(db, "ip", "203.0.113.20", threat_level="suspicious", threat_type="dga")
        ioc_expired = _ioc(db, "ip", "203.0.113.30", expires_at=now - timedelta(minutes=5))
        ioc_inactive = _ioc(db, "ip", "203.0.113.31", is_active=False)
        # Unobserved types and unrelated values must not be loaded or cached.
        _ioc(db, "domain", "unseen.t43.invalid")
        for i in range(250):
            _ioc(db, "ip", f"198.18.{i // 250}.{i % 250 + 1}", threat_level="suspicious")
        db.commit()
        ioc_a_id, ioc_b_id = ioc_a.id, ioc_b.id
        expired_id, inactive_id = ioc_expired.id, ioc_inactive.id
    with SessionLocal() as db:
        f_dst = _flow(db, src="10.0.0.5", dst="203.0.113.10")
        f_miss = _flow(db, src="10.0.0.6", dst="192.0.2.44")
        f_filtered = _flow(db, src="203.0.113.30", dst="203.0.113.31")
        f_both = _flow(db, src="203.0.113.10", dst="203.0.113.20")
        f_src = _flow(db, src="203.0.113.10", dst="192.0.2.45")
        ids = (f_dst.id, f_miss.id, f_filtered.id, f_both.id, f_src.id)
    f_dst_id, f_miss_id, f_filtered_id, f_both_id, f_src_id = ids
    missing_id = 987654321
    events = [
        _flow_event(f_dst_id),
        _flow_event(missing_id),
        _flow_event(f_miss_id),
        _flow_event(f_filtered_id),
        _flow_event(f_both_id),
        # Inline event without a persisted row still matches through the shim.
        {"type": "flow.created", "data": {"src_ip": "10.0.0.9", "src_port": 40123, "dst_ip": "203.0.113.20", "dst_port": 443}},
        _flow_event(f_src_id),
        _flow_event(f_dst_id),
    ]
    captured: list[tuple[str, object]] = []
    owner_thread = threading.get_ident()

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        if threading.get_ident() != owner_thread:
            return
        captured.append((statement, parameters))

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    try:
        matcher._handle_capture_batch(events)
    finally:
        event.remove(engine, "before_cursor_execute", before_cursor_execute)
    statements = [" ".join(sql.split()) for sql, _params in captured]
    selects = [sql for sql in statements if sql.startswith("SELECT ")]
    flow_selects = [sql for sql in selects if " FROM flows" in sql]
    ioc_selects = [sql for sql in selects if " FROM iocs" in sql]
    candidate_selects = [sql for sql in ioc_selects if "iocs.normalized_value IN" in sql]
    assert len(flow_selects) == 1, flow_selects
    flow_sql = flow_selects[0]
    assert "flows.id IN" in flow_sql
    for name in ("id", "src_ip", "src_port", "dst_ip", "dst_port", "src_asset_id", "dst_asset_id"):
        assert f"flows.{name}" in flow_sql
    # Heavy JSON and unrelated columns are not hydrated by the prefetch.
    assert "flows.http" not in flow_sql and "flows.metadata" not in flow_sql
    assert "flows.bytes_total" not in flow_sql
    # has_ioc existence probe + exactly one candidate query for the one observed type.
    assert len(ioc_selects) == 2, ioc_selects
    assert len(candidate_selects) == 1, candidate_selects
    params_text = str(captured[[i for i, (sql, _p) in enumerate(captured) if " ".join(sql.split()) == candidate_selects[0]][0]][1])
    assert "203.0.113.10" in params_text and "203.0.113.20" in params_text
    assert "unseen.t43.invalid" not in params_text
    assert "198.18.1.1" not in params_text and "198.18.0.1" not in params_text

    with SessionLocal() as db:
        alerts = _read_alerts(db)
        got = [(a.ioc_id, a.flow_id, a.severity, a.evidence["matched_fields"], a.hit_count) for a in alerts]
        assert got == [
            (ioc_a_id, f_dst_id, "high", ["dst_ip"], 2),
            (ioc_a_id, f_both_id, "high", ["src_ip"], 1),
            (ioc_b_id, f_both_id, "medium", ["dst_ip"], 1),
            (ioc_b_id, None, "medium", ["dst_ip"], 1),
            (ioc_a_id, f_src_id, "high", ["src_ip"], 1),
        ], got
        assert alerts[0].dst_ip == "203.0.113.10" and alerts[0].src_ip == "10.0.0.5"
        assert alerts[2].alert_type == "ioc_match" and alerts[2].engine == "intel"
        assert alerts[3].evidence["entity_id"] is None
        assert alerts[3].dedup_key == f"ioc:{ioc_b_id}:flow:0"
        assert _read_ioc(db, ioc_a_id).hit_count == 4
        assert _read_ioc(db, ioc_b_id).hit_count == 2
        assert _read_ioc(db, expired_id).hit_count == 0
        assert _read_ioc(db, inactive_id).hit_count == 0


def test_batch_prefetch_all_entity_kinds_columns_and_matches(clean_db):
    """DNS/TLS/file rows use only needed columns; single merged query per type."""
    ja3 = "eb1d94daa7e0344597e756a1fb6e7054"
    fake_sha = "a" * 64
    source_url = "http://dl.evil.test/payload.exe"
    with SessionLocal() as db:
        ioc_dom = _ioc(db, "domain", "evil-c2.test", threat_type="dga")
        ioc_ans = _ioc(db, "ip", "198.51.100.77", threat_level="suspicious")
        ioc_ja3 = _ioc(db, "ja3", ja3)
        ioc_sha = _ioc(db, "sha256", fake_sha, threat_type="trojan")
        ioc_host = _ioc(db, "domain", "dl.evil.test")
        ioc_ip = _ioc(db, "ip", "203.0.113.99", threat_level="suspicious")
        ioc_url = _ioc(db, "url", source_url)
        db.commit()
        ioc_ids = {row: obj.id for row, obj in {"dom": ioc_dom, "ans": ioc_ans, "ja3": ioc_ja3, "sha": ioc_sha, "host": ioc_host, "ip": ioc_ip, "url": ioc_url}.items()}
        dns = DnsRecord(
            query_time=utcnow(), src_ip="10.0.0.7", src_port=50000,
            dst_ip="10.0.0.2", dst_port=53, query_name="sub.evil-c2.test", query_type="A",
            answers=[{"type": "A", "data": "198.51.100.77", "ttl": 60}],
        )
        tls = TlsSession(
            src_ip="10.0.0.8", src_port=51000, dst_ip="203.0.113.50", dst_port=443,
            sni="c2.evil-c2.test", ja3=ja3, cert_sha256=fake_sha,
            cert_subject="CN=not-needed-by-matcher", cert_issuer="CN=not-needed-either",
        )
        rfile = RecoveredFile(
            filename="payload.exe", storage_path="files/t43/not-needed/payload.exe", sha256=fake_sha,
            source_url=source_url, source_ip="10.0.0.8", dest_ip="203.0.113.99",
        )
        db.add_all([dns, tls, rfile])
        db.commit()
        dns_id, tls_id, file_id = dns.id, tls.id, rfile.id
        assert ioc_url.normalized_value == source_url
    events = [
        {"type": "dns.created", "data": {"dns_record": {"id": dns_id}}},
        {"type": "dns_record.created", "data": {"dns_record_id": 987654322}},
        {"type": "tls.created", "data": {"tls_session": {"id": tls_id}}},
        {"type": "file.recovered", "data": {"recovered_file": {"id": file_id}}},
    ]
    captured: list[str] = []
    owner_thread = threading.get_ident()

    def before_cursor_execute(conn, cursor, statement, parameters, context, executemany):
        if threading.get_ident() != owner_thread:
            return
        captured.append(" ".join(statement.split()))

    event.listen(engine, "before_cursor_execute", before_cursor_execute)
    try:
        matcher._handle_capture_batch(events)
    finally:
        event.remove(engine, "before_cursor_execute", before_cursor_execute)
    selects = [sql for sql in captured if sql.startswith("SELECT ")]
    for table in ("dns_records", "tls_sessions", "recovered_files"):
        found = [sql for sql in selects if f" FROM {table}" in sql]
        assert len(found) == 1, (table, found)
    dns_sql = next(sql for sql in selects if " FROM dns_records" in sql)
    tls_sql = next(sql for sql in selects if " FROM tls_sessions" in sql)
    file_sql = next(sql for sql in selects if " FROM recovered_files" in sql)
    for name in ("id", "query_name", "query_type", "answers", "src_ip", "dst_ip", "asset_id"):
        assert f"dns_records.{name}" in dns_sql
    assert "dns_records.response_code" not in dns_sql and "dns_records.threat_flags" not in dns_sql
    for name in ("id", "sni", "ja3", "ja3s", "cert_sha256", "src_ip", "dst_ip", "dst_port", "asset_id"):
        assert f"tls_sessions.{name}" in tls_sql
    assert "tls_sessions.cert_subject" not in tls_sql and "tls_sessions.timing_stats" not in tls_sql
    for name in ("id", "filename", "sha256", "md5", "sha1", "source_url", "source_ip", "dest_ip"):
        assert f"recovered_files.{name}" in file_sql
    assert "recovered_files.storage_path" not in file_sql
    candidate_selects = [sql for sql in selects if " FROM iocs" in sql and "iocs.normalized_value IN" in sql]
    assert len(candidate_selects) == 5, candidate_selects  # domain, ip, ja3, sha256, url
    with SessionLocal() as db:
        alerts = _read_alerts(db)
        got = [(a.ioc_id, a.evidence["entity_type"], a.evidence["entity_id"], a.evidence["matched_fields"]) for a in alerts]
        assert got == [
            (ioc_ids["dom"], "dns_record", dns_id, ["base_domain"]),
            (ioc_ids["ans"], "dns_record", dns_id, ["answers"]),
            (ioc_ids["dom"], "tls_session", tls_id, ["base_domain"]),
            (ioc_ids["ja3"], "tls_session", tls_id, ["ja3"]),
            (ioc_ids["sha"], "tls_session", tls_id, ["cert_sha256"]),
            (ioc_ids["sha"], "recovered_file", file_id, ["sha256"]),
            (ioc_ids["url"], "recovered_file", file_id, ["source_url"]),
            (ioc_ids["host"], "recovered_file", file_id, ["source_url_host"]),
            (ioc_ids["ip"], "recovered_file", file_id, ["dest_ip"]),
        ], got
        assert alerts[0].dns_record_id == dns_id and alerts[0].src_ip == "10.0.0.7"
        assert alerts[2].tls_session_id == tls_id and alerts[2].severity == "high"
        assert alerts[3].severity == "high" and alerts[5].severity == "high"
        assert alerts[8].file_id == file_id and alerts[8].src_ip == "10.0.0.8" and alerts[8].dst_ip == "203.0.113.99"
        expected_hits = {"dom": 2, "ans": 1, "ja3": 1, "sha": 2, "host": 1, "ip": 1, "url": 1}
        for name, hits in expected_hits.items():
            row = _read_ioc(db, ioc_ids[name])
            assert row.hit_count == hits, name


def test_batch_updates_alerts_and_next_batch_sees_db_changes(clean_db):
    """Second call updates existing alerts; deactivation/new IOC visible next batch."""
    with SessionLocal() as db:
        old_ioc = _ioc(db, "ip", "203.0.113.50")
        db.commit()
        old_id = old_ioc.id
    with SessionLocal() as db:
        first_flow = _flow(db, src="10.0.0.5", dst="203.0.113.50")
        first_flow_id = first_flow.id
    matcher._handle_capture_batch([_flow_event(first_flow_id)])
    with SessionLocal() as db:
        first = _read_alerts(db)
        assert len(first) == 1
        first_alert_id = first[0].id
        assert first[0].hit_count == 1 and first[0].ioc_id == old_id
        assert first[0].evidence["matched_fields"] == ["dst_ip"]
        assert _read_ioc(db, old_id).hit_count == 1

    # Same flow in a later batch merges the alert (updated event) and counts.
    matcher._handle_capture_batch([_flow_event(first_flow_id)])
    with SessionLocal() as db:
        updated = _read_alerts(db)
        assert len(updated) == 1 and updated[0].id == first_alert_id
        assert updated[0].hit_count == 2 and updated[0].ioc_id == old_id
        assert updated[0].dedup_key == f"ioc:{old_id}:flow:{first_flow_id}"
        assert _read_ioc(db, old_id).hit_count == 2
        assert _read_ioc(db, old_id).last_hit_at is not None

    with SessionLocal() as db:
        old = db.get(Ioc, old_id)
        assert old is not None
        old.is_active = False
        fresh = _ioc(db, "ip", "203.0.113.51")
        db.commit()
        fresh_id = fresh.id
    with SessionLocal() as db:
        fresh_flow = _flow(db, src="10.0.0.6", dst="203.0.113.51")
        fresh_flow_id = fresh_flow.id
    # Batch cache is gone; deactivation and the newly active IOC both apply.
    matcher._handle_capture_batch([_flow_event(first_flow_id), _flow_event(fresh_flow_id)])
    with SessionLocal() as db:
        final = _read_alerts(db)
        assert len(final) == 2
        assert final[0].id == first_alert_id and final[0].hit_count == 2
        assert final[1].ioc_id == fresh_id and final[1].flow_id == fresh_flow_id
        assert final[1].hit_count == 1
        assert final[1].dedup_key == f"ioc:{fresh_id}:flow:{fresh_flow_id}"
        assert _read_ioc(db, old_id).hit_count == 2
        assert _read_ioc(db, fresh_id).hit_count == 1


def test_batch_prefetch_error_rolls_back_and_per_event_fallback_still_alerts(clean_db, monkeypatch):
    """Prefetch/body failure keeps the existing per-event recovery path."""
    with SessionLocal() as db:
        ioc = _ioc(db, "ip", "203.0.113.60")
        db.commit()
        ioc_id = ioc.id
    with SessionLocal() as db:
        f1 = _flow(db, src="10.0.0.5", dst="203.0.113.60")
        f2 = _flow(db, src="10.0.0.6", dst="203.0.113.60")
        ids = (f1.id, f2.id)
    original = matcher._prefetch_batch_rows
    calls = []

    def boom(db, wanted):
        calls.append(sorted(wanted))
        raise RuntimeError("t43 injected prefetch failure")

    monkeypatch.setattr(matcher, "_prefetch_batch_rows", boom)
    matcher._handle_capture_batch([_flow_event(ids[0]), _flow_event(ids[1])])
    assert len(calls) == 1
    with SessionLocal() as db:
        alerts = _read_alerts(db)
        assert [(a.ioc_id, a.flow_id, a.hit_count) for a in alerts] == [
            (ioc_id, ids[0], 1), (ioc_id, ids[1], 1),
        ]
        assert _read_ioc(db, ioc_id).hit_count == 2
    monkeypatch.setattr(matcher, "_prefetch_batch_rows", original)
