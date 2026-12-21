"""r16: compute reductions preserving batch visibility and matching semantics."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from app.core import SessionLocal, utcnow
from app.domains.detection import orchestrator
from app.domains.detection.av_engine import ScanSegments
from app.domains.incidents import service as incidents_service
from app.models.incident import CorrelationRule, Incident
from app.models.traffic import DnsRecord, Flow, TlsSession


def _flow(db, path, http):
    row = Flow(
        flow_key="r16-" + uuid.uuid4().hex,
        src_ip="192.0.2.16", src_port=41000, dst_ip="198.51.100.16", dst_port=443,
        protocol="TCP", app_protocol="TLS", direction="outbound", start_time=utcnow(),
        http=http, meta={"r16": "keep"},
    )
    db.add(row)
    db.flush()
    if path == "dns":
        db.add(DnsRecord(
            flow_id=row.id, query_time=utcnow(), src_ip="192.0.2.16", dst_ip="198.51.100.16",
            query_name="r16.example", answers=[], threat_flags=[],
        ))
    elif path == "tls":
        db.add(TlsSession(
            flow_id=row.id, src_ip="192.0.2.16", src_port=41000, dst_ip="198.51.100.16",
            dst_port=443, sni="r16.example",
        ))
    else:
        db.add(DnsRecord(
            flow_id=row.id, query_time=utcnow(), src_ip="192.0.2.16", dst_ip="198.51.100.16",
            query_name="r16-dns.example", answers=[], threat_flags=[],
        ))
        db.add(TlsSession(
            flow_id=row.id, src_ip="192.0.2.16", src_port=41000, dst_ip="198.51.100.16",
            dst_port=443, sni="r16-tls.example",
        ))
    db.flush()
    return row


def test_prefetch_cache_is_incremental_and_reused_without_extra_reads(clean_db):
    with SessionLocal() as db:
        f1 = _flow(db, "both", {"host": "r16-a.invalid"})
        f2 = _flow(db, "dns", {"host": "r16-b.invalid"})
        ids = (int(f1.id), int(f2.id))
        db.commit()
        db.expunge_all()
        tx = orchestrator._BatchTxn(db)
        maps1 = orchestrator._tx_flow_maps(tx, db, [{"flow_id": ids[0]}])
        assert set(maps1[0]) == {ids[0]} and set(maps1[1]) == {ids[0]}
        assert len(maps1[1][ids[0]][0]) == 1 and len(maps1[1][ids[0]][1]) == 1
        assert tx.events["prefetch_loads"] == 1
        maps2 = orchestrator._tx_flow_maps(tx, db, [{"flow_id": ids[0]}, {"flow_id": ids[1]}])
        assert set(maps2[0]) == set(ids) and maps2[0] is maps1[0] and maps2[1] is maps1[1]
        assert len(maps2[1][ids[1]][0]) == 1 and len(maps2[1][ids[1]][1]) == 0
        assert tx.events["prefetch_loads"] == 2
        assert tx.events["prefetch_incremental"] == 1
        maps3 = orchestrator._tx_flow_maps(tx, db, [{"flow_id": ids[0]}, {"flow_id": ids[1]}])
        assert maps3[0] is maps1[0] and maps3[1] is maps1[1]
        assert tx.events["prefetch_reused"] == 1
        assert tx.events["prefetch_loads"] == 2


def test_incident_merge_prefetch_keeps_exact_membership_for_many_group_keys(clean_db):
    t0 = datetime(2026, 12, 20, 2, 0, tzinfo=timezone.utc)
    with SessionLocal() as db:
        db.execute(update(CorrelationRule).values(enabled=False))
        rule = CorrelationRule(
            name="r16-many-keys", enabled=True, priority=1,
            conditions={"operator": "and", "items": [{"field": "alert_type", "op": "eq", "value": "r16_probe"}]},
            group_by=["dst_ip"], window_seconds=60, min_alerts=2,
            severity="high", attack_type="r16_probe", mitre_stages=[], is_builtin=False,
        )
        db.add(rule)
        db.flush()
        other = CorrelationRule(
            name="r16-other-rule", enabled=True, priority=2,
            conditions={"operator": "and", "items": []}, group_by=["dst_ip"],
            window_seconds=60, min_alerts=2, severity="high", attack_type="r16_other",
            mitre_stages=[], is_builtin=False,
        )
        db.add(other)
        db.flush()
        wanted = [json.dumps([f"10.16.1.{i}"]) for i in range(5)]
        distractors = [json.dumps([f"10.16.2.{i}"]) for i in range(12)]

        def add_incident(rule_id, key, status="open"):
            inc = Incident(
                incident_uid="INC-R16-" + uuid.uuid4().hex[:18].upper(),
                title="r16 prefetch", status=status, severity="high",
                first_seen=t0, last_seen=t0, kill_chain_phases=[], mitre_tactics=[],
                affected_asset_ids=[], tags=[], extra={"correlation_rule_id": rule_id, "group_key": key},
            )
            db.add(inc)
            return inc

        present = [add_incident(int(rule.id), key) for key in wanted]
        for key in distractors:
            add_incident(int(rule.id), key)
        add_incident(int(rule.id), wanted[0], status="resolved")
        add_incident(int(other.id), wanted[1])
        db.commit()
        present_ids = [int(row.id) for row in present]
        wide_keys = wanted + [json.dumps([f"10.16.9.{i}"]) for i in range(70)]
        wide = incidents_service._prefetch_merge_incident_index(db, rule, wide_keys)
        assert set(wide) == set(wanted)
        for key in wanted:
            assert [int(row.id) for row in wide[key]] == [present_ids[wanted.index(key)]]
            assert wide[key][0].status == "open"
        narrow = incidents_service._prefetch_merge_incident_index(db, rule, wanted)
        assert {k: [int(x.id) for x in v] for k, v in narrow.items()} == {
            k: [int(x.id) for x in v] for k, v in wide.items()
        }


def test_scan_segments_lowercase_cache_preserves_ci_and_offset_results():
    raw = [(0, b"xxAbCdxx"), (8, b"yyZzQq")]
    segs = ScanSegments(raw, 16, False)
    assert segs.find_ne_bytes_ci(b"abcd") == 2
    assert segs.find_ne_bytes_ci(b"zzqq") == 10
    assert segs.find_ne_bytes_ci(b"missing") is None
    assert segs.find_ne_bytes_ci(b"AbCd", offset=2) == 2
    assert segs.find_ne_bytes_ci(b"AbCd", offset=3) is None
    assert segs.find_ne_bytes(b"AbCd") == 2
    # Segments themselves are never replaced, and the lowered view is reused.
    assert segs.segments == raw
    first = segs._lowered()
    second = segs._lowered()
    assert first is second
    assert first == [(0, b"xxabcdxx"), (8, b"yyzzqq")]
