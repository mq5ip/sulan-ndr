"""PCAP capacity cap and data-disk watermark retention tests."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from app.core import utcnow
from app.domains.capture import service, storage
from app.models.alert import Alert
from app.models.traffic import PcapFile


def _put_settings(client, headers, **values):
    items = [{"key": key.replace("__", "."), "value": value} for key, value in values.items()]
    r = client.put("/api/v1/system/settings", headers=headers, json={"items": items})
    assert r.status_code == 200, r.text
    return r


def _add_pcap(db_session, *, label: str, size_bytes: int, created_at, **extra) -> tuple[PcapFile, str]:
    rel, _digest, _size = storage.store_pcap_slice(b"quota-test", label=label)
    pf = PcapFile(
        filename=f"{label}.pcap",
        storage_path=rel,
        size_bytes=size_bytes,
        source="slice",
        created_at=created_at,
        **extra,
    )
    db_session.add(pf)
    db_session.commit()
    return pf, rel


def test_pcap_max_capacity_removes_oldest_and_preserves_references(client, admin_headers, db_session, monkeypatch):
    monkeypatch.setattr(service, "_data_disk_usage", lambda: (100 * 1024 ** 3, 1 * 1024 ** 3, 1.0))
    _put_settings(client, admin_headers, retention__pcap_max_mb=1, retention__pcap_disk_max_percent=85)
    now = utcnow()
    rows = []
    paths = []
    for i, days in enumerate((3, 2, 1)):
        pf, rel = _add_pcap(
            db_session,
            label=f"quota-cap-{i}",
            size_bytes=600 * 1024,
            created_at=now - timedelta(days=days),
        )
        rows.append(pf)
        paths.append(rel)
    db_session.add(Alert(alert_uid="quota-ref-oldest", title="quota ref", severity="low", pcap_file_id=rows[0].id))
    db_session.commit()
    try:
        result = service.run_retention()
        assert set(result) == {"flows", "pcaps", "files"}
        assert result["pcaps"] == 2
        db_session.expire_all()
        remaining = {
            pf.id
            for pf in db_session.scalars(select(PcapFile).where(PcapFile.storage_path.in_(paths))).all()
        }
        assert remaining == {rows[0].id}
        assert storage.stored_file_exists(paths[0])
        assert not storage.stored_file_exists(paths[1])
        assert not storage.stored_file_exists(paths[2])
    finally:
        for rel in paths:
            storage.delete_stored_file(rel)


def test_pcap_disk_watermark_cleans_to_hysteresis_target(client, admin_headers, db_session, monkeypatch):
    total = 1000 * 1024 * 1024
    state = {"used": int(total * 0.90), "percent": 90.0}
    monkeypatch.setattr(service, "_data_disk_usage", lambda: (total, state["used"], state["percent"]))
    _put_settings(client, admin_headers, retention__pcap_max_mb=0, retention__pcap_disk_max_percent=85)
    now = utcnow()
    rows = []
    paths = []
    for i, days in enumerate((4, 3, 2, 1)):
        pf, rel = _add_pcap(
            db_session,
            label=f"quota-disk-{i}",
            size_bytes=40 * 1024 * 1024,
            created_at=now - timedelta(days=days),
            related_alert_id=1 if i == 0 else None,
        )
        rows.append(pf)
        paths.append(rel)
    try:
        # 90% >= 85%: free down to 80% => need 100MB; oldest is referenced, next 3 free 120MB.
        result = service.run_pcap_quota()
        assert result == {"pcaps": 3}
        db_session.expire_all()
        remaining = {
            pf.id
            for pf in db_session.scalars(select(PcapFile).where(PcapFile.storage_path.in_(paths))).all()
        }
        assert remaining == {rows[0].id}
        assert storage.stored_file_exists(paths[0])
        assert all(not storage.stored_file_exists(p) for p in paths[1:])

        # Hysteresis: 84.9% is below the 85% threshold, so nothing is deleted.
        state["used"] = int(total * 0.849)
        state["percent"] = 84.9
        extra, extra_path = _add_pcap(
            db_session,
            label="quota-below-threshold",
            size_bytes=10 * 1024 * 1024,
            created_at=now,
        )
        paths.append(extra_path)
        rows.append(extra)
        assert service.run_pcap_quota() == {"pcaps": 0}
        db_session.expire_all()
        assert db_session.get(PcapFile, extra.id) is not None
        assert storage.stored_file_exists(extra_path)
    finally:
        for rel in paths:
            storage.delete_stored_file(rel)


def test_pcap_quota_never_deletes_referenced_files(client, admin_headers, db_session, monkeypatch):
    total = 1000 * 1024 * 1024
    monkeypatch.setattr(service, "_data_disk_usage", lambda: (total, int(total * 0.95), 95.0))
    _put_settings(client, admin_headers, retention__pcap_max_mb=0, retention__pcap_disk_max_percent=85)
    now = utcnow()
    rows = []
    paths = []
    for i, extra in enumerate(({"related_alert_id": 7}, {"related_incident_id": 9})):
        pf, rel = _add_pcap(
            db_session,
            label=f"quota-protected-{i}",
            size_bytes=100 * 1024 * 1024,
            created_at=now - timedelta(days=2 - i),
            **extra,
        )
        rows.append(pf)
        paths.append(rel)
    try:
        assert service.run_pcap_quota() == {"pcaps": 0}
        db_session.expire_all()
        for pf in rows:
            assert db_session.get(PcapFile, pf.id) is not None
        assert all(storage.stored_file_exists(p) for p in paths)
    finally:
        for rel in paths:
            storage.delete_stored_file(rel)

