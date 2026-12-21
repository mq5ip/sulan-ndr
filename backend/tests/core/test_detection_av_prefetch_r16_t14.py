"""r16: ambient AV batch prefetches recovered files once and keeps per-file results."""
from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import uuid
from pathlib import Path

from sqlalchemy import event, update

from app.core import SessionLocal, utcnow
from app.core.db import engine
from app.domains.detection import orchestrator
from app.models.signature import AvSignature
from app.models.traffic import Flow, RecoveredFile


def test_ambient_av_batch_prefetches_records_once(clean_db):
    db = SessionLocal()
    listener = None
    token = None
    root = None
    try:
        db.execute(update(AvSignature).values(enabled=False))
        db.add(AvSignature(
            signature_id="T16AV0001", name="r16 av", description="r16 marker",
            match_type="string", pattern="R16_AV_MARKER", pattern_encoding="ascii",
            file_types=["bin"], enabled=True, severity="high", alert_type="malware",
            malware_family="r16-test", is_builtin=False, source="custom",
        ))
        flow = Flow(
            flow_key="r16-av-" + uuid.uuid4().hex,
            src_ip="192.0.2.16", src_port=42160, dst_ip="198.51.100.16", dst_port=8080,
            protocol="TCP", app_protocol="HTTP", direction="outbound", start_time=utcnow(),
        )
        db.add(flow)
        db.flush()
        # r17: always an absolute sample root so product path resolution sees
        # the same file regardless of cwd / NDR_DATA_DIR.  Clean it up below.
        root = Path(os.environ.get("NDR_TEST_TMP_ROOT") or tempfile.gettempdir()).resolve() / (
            "ndr-r16-av-" + uuid.uuid4().hex
        )
        root.mkdir(parents=True, exist_ok=False)
        records = []
        payloads = [b"\x00R16_AV_MARKER\x00tail", b"\x00benign\x00", b"benign-again"]
        for i, raw in enumerate(payloads):
            sample = root / f"sample-{i}.bin"
            sample.write_bytes(raw)
            rec = RecoveredFile(
                flow_id=int(flow.id), filename=sample.name, storage_path=str(sample),
                size_bytes=len(raw), md5=hashlib.md5(raw).hexdigest(),
                sha1=hashlib.sha1(raw).hexdigest(), sha256=hashlib.sha256(raw).hexdigest(),
                file_type="bin", source_protocol="HTTP", direction="download",
            )
            db.add(rec)
            records.append(rec)
        db.commit()
        ids = [int(r.id) for r in records]

        selects = []

        def before(conn, cursor, statement, parameters, context, executemany):
            text = " ".join(str(statement).split()).lower()
            if text.startswith("select") and " from recovered_files " in text + " ":
                selects.append(text)

        listener = before
        event.listen(engine, "before_cursor_execute", before)
        tx = orchestrator._BatchTxn(db)
        token = orchestrator._BATCH_TXN.set(tx)
        outcomes = orchestrator._file_av_batch_once([{"file_id": fid} for fid in ids])
        assert [int(fid) for fid, _ in outcomes] == ids
        assert len(selects) == 1
        assert tx.ms.get("file_av", 0) >= 0
        db.flush()
        db.expire_all()
        assert db.get(RecoveredFile, ids[0]).av_verdict == "malicious"
        assert db.get(RecoveredFile, ids[1]).av_verdict == "clean"
        assert db.get(RecoveredFile, ids[2]).av_verdict == "clean"
    finally:
        if root is not None:
            shutil.rmtree(root, ignore_errors=True)
        if token is not None:
            orchestrator._BATCH_TXN.reset(token)
        if listener is not None:
            event.remove(engine, "before_cursor_execute", listener)
        db.rollback()
        db.close()
