"""AV engine / file scanning tests: synthetic markers, heuristics, custom signatures, rescan, orchestrator.

All samples here are harmless synthetic byte sequences or plain text; no malware, no
antivirus test strings and no executable samples are generated or written to disk.
"""
from __future__ import annotations

import hashlib
import types

from sqlalchemy import select

from app.core import event_bus, settings, utcnow
from app.domains.detection import av_engine
from app.models.alert import Alert
from app.models.traffic import RecoveredFile

SCAN = "/api/v1/detection/files/{}/scan"
RESCAN = "/api/v1/detection/rescan"

def _files_dir():
    d = settings.data_dir / "files"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_file(name, content):
    p = _files_dir() / name
    if isinstance(content, str):
        content = content.encode("utf-8")
    p.write_bytes(content)
    return "files/" + name, hashlib.sha256(content).hexdigest(), len(content)


def _make_record(db, name, content, **over):
    rel, sha, size = _write_file(name, content)
    raw = content.encode("utf-8") if isinstance(content, str) else content
    rec = RecoveredFile(
        filename=name,
        storage_path=rel,
        size_bytes=size,
        md5=hashlib.md5(raw).hexdigest(),
        sha1=hashlib.sha1(raw).hexdigest(),
        sha256=sha,
        source_protocol="HTTP",
        direction="download",
        source_ip="198.51.100.10",
        dest_ip="198.51.100.20",
        first_seen=utcnow(),
    )
    for k, v in over.items():
        setattr(rec, k, v)
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def _alerts(db, file_id):
    db.expire_all()
    return list(db.scalars(select(Alert).where(Alert.file_id == file_id, Alert.source == "av")).all())


def test_synthetic_marker_is_detected_and_alerts_dedup(client, db_session, analyst_headers, viewer_headers):
    marker = "TJ-AV-TEST-MARKER"
    sig = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "TJ synthetic marker rule", "severity": "critical", "match_type": "string", "pattern": marker, "malware_family": "TJ_Synthetic_Test"},
        headers=analyst_headers,
    )
    assert sig.status_code == 201, sig.text
    sig_id = sig.json()["signature_id"]
    content = ("harmless synthetic text: " + marker + " :end of synthetic sample\n").encode("utf-8")
    rec = _make_record(db_session, "tj-synthetic-sample.txt", content)
    expected_sha = hashlib.sha256(content).hexdigest()

    assert client.post(SCAN.format(rec.id), headers=viewer_headers).status_code == 403
    resp = client.post(SCAN.format(rec.id), headers=analyst_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["file_id"] == rec.id
    assert body["filename"] == "tj-synthetic-sample.txt"
    assert body["sha256"] == expected_sha
    assert body["verdict"] == "malicious"
    assert body["av_verdict"] == "malicious"
    assert body["scanned_at"]
    hit = next(m for m in body["matched"] if m["signature_id"] == sig_id)
    assert hit["match_type"] == "string"
    assert hit["malware_family"] == "TJ_Synthetic_Test"
    assert hit["severity"] == "critical"
    assert hit["evidence"]["sha256"] == expected_sha
    assert hit["evidence"]["file_id"] == rec.id
    assert len(body["alerts_created"]) >= 1

    db_session.expire_all()
    rec_db = db_session.get(RecoveredFile, rec.id)
    assert rec_db.av_verdict == "malicious"
    assert rec_db.av_signature == sig_id
    assert rec_db.malware_family == "TJ_Synthetic_Test"
    alerts = _alerts(db_session, rec.id)
    mine = [a for a in alerts if a.av_signature_id == sig_id]
    assert len(mine) == 1
    a = mine[0]
    assert a.source == "av" and a.engine == "av"
    assert a.severity == "critical"
    assert a.dedup_key == "av:" + sig_id + ":" + expected_sha
    assert a.evidence["file_id"] == rec.id
    assert a.evidence["sha256"] == expected_sha
    assert a.evidence["signature_id"] == sig_id
    assert a.evidence["match_type"] == "string"

    # rescanning merges into the existing alert instead of creating a duplicate
    resp2 = client.post(SCAN.format(rec.id), headers=analyst_headers)
    assert resp2.status_code == 200, resp2.text
    body2 = resp2.json()
    assert body2["verdict"] == "malicious"
    assert body2["alerts_created"] == []
    alerts2 = _alerts(db_session, rec.id)
    assert len(alerts2) == len(alerts)
    assert all(x.hit_count >= 2 for x in alerts2)

    summary = client.get("/api/v1/detection/summary", headers=viewer_headers).json()
    assert summary["files"]["malicious"] >= 1
    assert summary["files"]["total"] >= 1
    assert summary["last_scan_at"] is not None


def test_in_memory_bytes_matching():
    # The AV engine can match synthetic markers in memory without touching the filesystem.
    data = b"prefix tj-mem-marker-01 suffix"
    hashes = {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
    }

    def sig(**kw):
        base = dict(enabled=True, match_type="string", pattern="TJ-MEM-MARKER-01", pattern_encoding="ascii", case_sensitive=False, offset=None, min_file_size=None, max_file_size=None, file_types=None, signature_id="x", severity="high", name="x", confidence=80)
        base.update(kw)
        return types.SimpleNamespace(**base)

    s1 = sig(signature_id="mem-1")
    s2 = sig(signature_id="mem-2", match_type="byte_pattern", pattern="737566666978", pattern_encoding="hex")
    s3 = sig(signature_id="mem-3", match_type="hash_sha256", pattern=hashlib.sha256(data).hexdigest())
    s4 = sig(signature_id="mem-4", pattern="TJ-AV-NOT-PRESENT")
    matches = av_engine.scan_signatures([s1, s2, s3, s4], data=data, hashes=hashes, filename="mem.bin")
    ids = {m.signature.signature_id for m in matches}
    assert ids == {"mem-1", "mem-2", "mem-3"}, ids
    by_id = {m.signature.signature_id: m for m in matches}
    assert by_id["mem-1"].evidence.get("offset") == 7
    assert by_id["mem-2"].evidence.get("offset") == data.find(b"suffix")

def test_normal_file_is_clean(client, db_session, analyst_headers):
    content = b"Hello, this is a completely harmless text document.\n" * 20
    rec = _make_record(db_session, "readme.txt", content)
    resp = client.post(SCAN.format(rec.id), headers=analyst_headers)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["verdict"] == "clean"
    assert body["av_verdict"] == "clean"
    assert body["matched"] == []
    assert body["alerts_created"] == []
    db_session.expire_all()
    assert db_session.get(RecoveredFile, rec.id).av_verdict == "clean"
    assert _alerts(db_session, rec.id) == []


def test_scan_missing_record_and_missing_file(client, db_session, analyst_headers):
    assert client.post(SCAN.format(999999), headers=analyst_headers).status_code == 404
    rec = RecoveredFile(filename="ghost.bin", storage_path="files/does-not-exist.bin", sha256="0" * 64, size_bytes=1)
    db_session.add(rec)
    db_session.commit()
    db_session.refresh(rec)
    r = client.post(SCAN.format(rec.id), headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "FILE_UNAVAILABLE"
    # record remains unknown
    db_session.expire_all()
    assert db_session.get(RecoveredFile, rec.id).av_verdict == "unknown"


def test_absolute_storage_path_and_elf_upx(client, db_session, analyst_headers):
    # ELF magic followed by UPX markers triggers the elf_upx heuristic
    content = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8 + b"UPX!" + b"A" * 64 + b"UPX0" + b"B" * 32
    p = _files_dir() / "packed.elf"
    p.write_bytes(content)
    rec = RecoveredFile(
        filename="packed.elf",
        storage_path=str(p),  # absolute path
        size_bytes=len(content),
        sha256=hashlib.sha256(content).hexdigest(),
        file_type="elf",
        av_verdict="unknown",
        first_seen=utcnow(),
    )
    db_session.add(rec)
    db_session.commit()
    db_session.refresh(rec)
    r = client.post(SCAN.format(rec.id), headers=analyst_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] in ("suspicious", "malicious")
    assert any(m["match_type"] == "heuristic" and m["evidence"].get("heuristic") == "elf_upx" for m in body["matched"]) or any(
        m["match_type"] == "byte_pattern" for m in body["matched"]
    )


def test_custom_signatures_scan_hash_and_double_extension(client, db_session, analyst_headers):
    content = b"unique custom payload bytes that should be flagged by md5 only\n"
    md5 = hashlib.md5(content).hexdigest()
    r = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "Custom MD5 test", "severity": "critical", "match_type": "hash_md5", "pattern": md5, "malware_family": "CustomTest"},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    sig_id = r.json()["signature_id"]
    rec = _make_record(db_session, "custom.bin", content)
    body = client.post(SCAN.format(rec.id), headers=analyst_headers).json()
    assert body["verdict"] == "malicious"
    hit = next(m for m in body["matched"] if m["signature_id"] == sig_id)
    assert hit["match_type"] == "hash_md5"
    assert hit["evidence"]["match_type"] == "hash_md5"
    assert body["alerts_created"]
    db_session.expire_all()
    assert db_session.get(RecoveredFile, rec.id).av_verdict == "malicious"

    # double extension heuristic
    rec2 = _make_record(db_session, "invoice.pdf.lnk", b"harmless synthetic fixture text, not an executable " * 4)
    body2 = client.post(SCAN.format(rec2.id), headers=analyst_headers).json()
    assert any(
        m["signature_id"] == "200006" or (m["match_type"] == "heuristic" and m["evidence"].get("heuristic") == "double_extension")
        for m in body2["matched"]
    ), body2["matched"]

    # disabled custom signature does not match
    sig_row = client.get("/api/v1/detection/av-signatures", params={"q": "Custom MD5 test"}, headers=analyst_headers).json()["items"][0]
    assert client.patch("/api/v1/detection/av-signatures/" + str(sig_row["id"]), json={"enabled": False}, headers=analyst_headers).status_code == 200
    rec3 = _make_record(db_session, "custom2.bin", content)
    body3 = client.post(SCAN.format(rec3.id), headers=analyst_headers).json()
    assert all(m["signature_id"] != sig_id for m in body3["matched"])
    assert body3["verdict"] == "clean"


def test_byte_pattern_and_string_signatures(client, db_session, analyst_headers):
    r = client.post(
        "/api/v1/detection/av-signatures",
        json={
            "name": "Custom byte pattern", "severity": "high", "match_type": "byte_pattern",
            "pattern": "de ad be ef", "pattern_encoding": "hex", "offset": 4, "malware_family": "ByteTest",
        },
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    bp_id = r.json()["signature_id"]
    rec = _make_record(db_session, "bytes.bin", b"HEAD" + b"\xde\xad\xbe\xef" + b"TAILpayload-long-enough-to-avoid-heuristics" * 2)
    body = client.post(SCAN.format(rec.id), headers=analyst_headers).json()
    hit = [m for m in body["matched"] if m["signature_id"] == bp_id]
    assert hit, body["matched"]
    assert hit[0]["match_type"] == "byte_pattern"
    assert hit[0]["evidence"].get("offset") == 4

    r = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "Custom string marker", "severity": "medium", "match_type": "string", "pattern": "SECRET-PAYLOAD-MARKER", "malware_family": "StringTest"},
        headers=analyst_headers,
    )
    assert r.status_code == 201, r.text
    str_id = r.json()["signature_id"]
    rec2 = _make_record(db_session, "marker.txt", b"prefix secret-payload-marker suffix")
    body2 = client.post(SCAN.format(rec2.id), headers=analyst_headers).json()
    hit2 = [m for m in body2["matched"] if m["signature_id"] == str_id]
    assert hit2 and hit2[0]["match_type"] == "string"
    assert body2["verdict"] == "suspicious"
    alerts = _alerts(db_session, rec2.id)
    assert any(a.av_signature_id == str_id and a.severity == "medium" for a in alerts)


def test_large_file_truncated_scan_flag(client, db_session, analyst_headers, monkeypatch):
    # Avoid allocating 50MB: shrink engine thresholds for this test
    from app.domains.detection import av_engine

    monkeypatch.setattr(av_engine, "MAX_FULL_SCAN_BYTES", 4096)
    monkeypatch.setattr(av_engine, "HEAD_SCAN_BYTES", 2048)
    monkeypatch.setattr(av_engine, "TAIL_SCAN_BYTES", 512)
    content = b"X" * 2048 + b"middle-unscanned-region" + b"Y" * 2048 + b"TAILMARKER-END"
    rec = _make_record(db_session, "big.bin", content)
    r = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "Tail marker", "severity": "high", "match_type": "string", "pattern": "TAILMARKER-END", "malware_family": "TruncTest"},
        headers=analyst_headers,
    )
    assert r.status_code == 201
    tail_id = r.json()["signature_id"]
    body = client.post(SCAN.format(rec.id), headers=analyst_headers).json()
    hit = [m for m in body["matched"] if m["signature_id"] == tail_id]
    assert hit, body["matched"]
    assert hit[0]["evidence"].get("truncated_scan") is True
    rec2 = _make_record(db_session, "big2.bin", b"X" * 2048 + b"MIDDLE-ONLY-MARKER" + b"Y" * 2048)
    r2 = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "Middle marker", "severity": "high", "match_type": "string", "pattern": "MIDDLE-ONLY-MARKER", "malware_family": "TruncTest"},
        headers=analyst_headers,
    )
    mid_id = r2.json()["signature_id"]
    body2 = client.post(SCAN.format(rec2.id), headers=analyst_headers).json()
    assert all(m["signature_id"] != mid_id for m in body2["matched"])


def _make_plain_record(db, name, content=b"harmless content for rescan tests\n"):
    rel, sha, size = _write_file(name, content) if content is not None else ("files/" + name, "0" * 64, 0)
    rec = RecoveredFile(filename=name, storage_path=rel, size_bytes=size, sha256=sha, av_verdict="unknown", first_seen=utcnow())
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec


def test_rescan_endpoints(client, db_session, analyst_headers, viewer_headers):
    r1 = _make_plain_record(db_session, "rs1.txt")
    r2 = _make_plain_record(db_session, "rs2.txt")
    r3 = _make_plain_record(db_session, "rs3-missing.txt", content=None)
    r4 = _make_plain_record(db_session, "rs4-marker.txt", b"prefix RS-RESCAN-MARKER suffix")
    msig = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "Rescan marker", "severity": "high", "match_type": "string", "pattern": "RS-RESCAN-MARKER", "malware_family": "RescanTest"},
        headers=analyst_headers,
    )
    assert msig.status_code == 201, msig.text

    assert client.post(RESCAN, json={"scope": "all"}, headers=viewer_headers).status_code == 403
    bad = client.post(RESCAN, json={"scope": "since", "since": "2026-01-01T00:00:00"}, headers=analyst_headers)
    assert bad.status_code == 422, bad.text

    res = client.post(RESCAN, json={"scope": "all", "limit": 2}, headers=analyst_headers)
    assert res.status_code == 200, res.text
    b = res.json()
    assert b["scanned"] == 2 and b["failed"] == 0
    for k in ("scanned", "alerts_created", "updated", "skipped", "failed", "duration_ms"):
        assert k in b

    res2 = client.post(RESCAN, json={"scope": "unscanned"}, headers=analyst_headers)
    assert res2.status_code == 200, res2.text
    b2 = res2.json()
    assert b2["scanned"] >= 1
    assert b2["alerts_created"] >= 1  # r4 marker record
    assert b2["skipped"] >= 1  # missing file

    db_session.expire_all()
    assert db_session.get(RecoveredFile, r1.id).av_verdict == "clean"
    assert db_session.get(RecoveredFile, r2.id).av_verdict == "clean"
    assert db_session.get(RecoveredFile, r3.id).av_verdict == "unknown"
    assert db_session.get(RecoveredFile, r4.id).av_verdict == "malicious"

    res3 = client.post(RESCAN, json={"scope": "all", "file_ids": [r3.id]}, headers=analyst_headers).json()
    assert res3["skipped"] == 1 and res3["scanned"] == 0

    res4 = client.post(RESCAN, json={"scope": "since", "since": "2099-01-01T00:00:00Z"}, headers=analyst_headers)
    assert res4.status_code == 200
    assert res4.json()["scanned"] == 0

    assert client.post(RESCAN, json={"limit": 5001}, headers=analyst_headers).status_code == 422
    assert client.post(RESCAN, json={"scope": "bogus"}, headers=analyst_headers).status_code == 422


def test_file_recovered_event_triggers_av_scan(client, db_session, analyst_headers):
    sig = client.post(
        "/api/v1/detection/av-signatures",
        json={"name": "TJ event marker rule", "severity": "high", "match_type": "string", "pattern": "TJ-EVENT-MARKER", "malware_family": "TJ_Event_Test"},
        headers=analyst_headers,
    )
    assert sig.status_code == 201, sig.text
    sig_id = sig.json()["signature_id"]
    rec = _make_record(db_session, "tj-event-sample.txt", b"harmless synthetic event sample TJ-EVENT-MARKER end\n")
    event_bus.emit("file.recovered", {"file_id": rec.id})
    db_session.expire_all()
    rec_db = db_session.get(RecoveredFile, rec.id)
    assert rec_db.av_verdict == "malicious"
    assert any(a.av_signature_id == sig_id for a in _alerts(db_session, rec.id)), "orchestrator did not create AV alerts on file.recovered"
