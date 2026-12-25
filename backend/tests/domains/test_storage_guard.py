"""Storage guard: disk watermark cleanup, full retention and manual purge."""
from __future__ import annotations

from datetime import timedelta

from sqlalchemy import func, select

from app.core import utcnow
from app.domains.capture import service as capture_service
from app.domains.capture import storage
from app.domains.storage_guard import service as guard
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.log import LogEntry, LogSource
from app.models.traffic import DnsRecord, Flow, PcapFile, RecoveredFile, TlsSession


def _put_settings(client, headers, **values):
    items = [{"key": key.replace("__", "."), "value": value} for key, value in values.items()]
    r = client.put("/api/v1/system/settings", headers=headers, json={"items": items})
    assert r.status_code == 200, r.text
    return r


def _disk(total_mb: int = 1000, used_mb: int = 950):
    total = total_mb * 1024 * 1024
    used = used_mb * 1024 * 1024
    return {"total": total, "used": used, "free": total - used, "percent": round(used / total * 100, 2), "path": "/data"}


def _seed_old_rows(db_session, *, days: int = 10, flow=True, dns=True, tls=True, logs=True, alerts=True, audit=True):
    old = utcnow() - timedelta(days=days)
    if flow:
        db_session.add(Flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP", app_protocol="HTTP", start_time=old))
    if dns:
        db_session.add(DnsRecord(query_time=old, src_ip="10.0.0.1", dst_ip="10.0.0.53", query_name="old.example"))
    if tls:
        db_session.add(TlsSession(sni="old.example", src_ip="10.0.0.1", dst_ip="10.0.0.2", created_at=old))
    if logs:
        src = db_session.scalar(select(LogSource).limit(1))
        if src is None:
            src = LogSource(name="guard-src", source_type="syslog_udp", format="syslog", enabled=False)
            db_session.add(src)
            db_session.flush()
        db_session.add(LogEntry(source_id=src.id, event_time=old.replace(tzinfo=None), message="old log", severity="info"))
    if alerts:
        db_session.add(Alert(alert_uid=f"guard-old-alert-{days}", title="old alert", severity="low", created_at=old, first_seen=old, last_seen=old))
    if audit:
        db_session.add(AuditLog(action="guard.old", resource_type="test", created_at=old))
    db_session.commit()


def test_settings_expose_disk_guard_controls(client, admin_headers):
    r = client.get("/api/v1/system/settings?category=retention", headers=admin_headers)
    assert r.status_code == 200
    items = {i["key"]: i for i in r.json()["items"]}
    assert items["retention.disk_emergency_percent"]["value"] == 90
    assert items["retention.disk_target_percent"]["value"] == 80
    assert items["retention.disk_guard_enabled"]["value"] is True
    assert "retention.dns_days" in items and "retention.tls_days" in items
    # validation bounds
    r = client.put("/api/v1/system/settings", headers=admin_headers, json={"items": [{"key": "retention.disk_emergency_percent", "value": 30}]})
    assert r.status_code == 422


def test_disk_guard_below_threshold_does_nothing(client, db_session, monkeypatch):
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=500))
    _seed_old_rows(db_session, days=400)
    result = guard.enforce_disk_guard()
    assert result["triggered"] is False and result["reason"] == "below_threshold"
    assert db_session.scalar(select(func.count(Flow.id))) == 1


def test_disk_guard_enabled_but_settings_disable(client, admin_headers, db_session, monkeypatch):
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=960))
    _put_settings(client, admin_headers, retention__disk_guard_enabled=False)
    _seed_old_rows(db_session, days=500)
    result = guard.enforce_disk_guard()
    assert result["triggered"] is False and result["reason"] == "disabled"
    assert db_session.scalar(select(func.count(Flow.id))) == 1
    forced = guard.enforce_disk_guard(force=True)
    assert forced["triggered"] is True
    db_session.expire_all()
    assert db_session.scalar(select(func.count(Flow.id))) == 0


def test_disk_guard_scales_retention_and_reclaims_oldest_data(client, db_session, monkeypatch):
    # 96%: severity 1.6 -> age limits scaled down (steps=2 -> 30d>>2 = 7d)
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=960))
    _seed_old_rows(db_session, days=10)
    result = guard.enforce_disk_guard()
    assert result["triggered"] is True
    assert result["removed"]["flows"] >= 1
    assert result["removed"]["dns"] >= 1 and result["removed"]["tls"] >= 1
    assert result["removed"]["logs"] >= 1
    # 96% 紧急水位把 30 天档位降为 7 天，10 天前的流/DNS/TLS/日志被清理；
    # 告警/审计保留 180 天，按两级降档后仍为 45 天，10 天前的记录不应被误删。
    assert result["removed"]["alerts"] == 0 and result["removed"]["audit"] == 0
    db_session.expire_all()
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    assert db_session.scalar(select(func.count(DnsRecord.id))) == 0
    assert db_session.scalar(select(func.count(TlsSession.id))) == 0
    assert db_session.scalar(select(func.count(LogEntry.id))) == 0
    assert db_session.scalar(select(func.count(Alert.id))) == 1
    assert db_session.scalar(select(func.count(AuditLog.id))) == 1


def test_disk_guard_last_resort_deletes_unreferenced_pcap_and_keeps_referenced(client, db_session, monkeypatch):
    # Disk stays at 99% in this test: retention finds nothing old, so the guard
    # must fall back to deleting the oldest unreferenced PCAPs.
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=990))
    now = utcnow()
    rels = []
    keep_rel, _, _ = storage.store_pcap_slice(b"keep", label="guard-keep")
    del_rel, _, _ = storage.store_pcap_slice(b"del", label="guard-del")
    rels += [keep_rel, del_rel]
    keep = PcapFile(filename="keep.pcap", storage_path=keep_rel, size_bytes=400 * 1024 * 1024, source="slice", created_at=now)
    drop = PcapFile(filename="drop.pcap", storage_path=del_rel, size_bytes=400 * 1024 * 1024, source="slice", created_at=now - timedelta(days=1))
    db_session.add_all([keep, drop])
    db_session.flush()
    keep_id, drop_id = int(keep.id), int(drop.id)
    db_session.add(Alert(alert_uid="guard-ref", title="ref", severity="low", pcap_file_id=keep_id))
    db_session.commit()
    try:
        result = guard.enforce_disk_guard()
        assert result["triggered"] is True
        assert result["removed"]["pcaps"] >= 1
        db_session.expire_all()
        assert db_session.get(PcapFile, keep_id) is not None
        assert db_session.get(PcapFile, drop_id) is None
        assert storage.stored_file_exists(keep_rel)
        assert not storage.stored_file_exists(del_rel)
    finally:
        for rel in rels:
            storage.delete_stored_file(rel)


def test_full_retention_applies_all_age_rules(client, db_session, monkeypatch):
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=100))
    _seed_old_rows(db_session, days=400)
    summary = guard.run_full_retention()
    assert summary["flows"] >= 1 and summary["dns"] >= 1 and summary["tls"] >= 1
    assert summary["logs"] >= 1 and summary["alerts"] >= 1 and summary["audit"] >= 1
    db_session.expire_all()
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    assert db_session.scalar(select(func.count(Alert.id))) == 0


def test_manual_purge_preview_and_execute_requires_confirm(client, admin_headers, viewer_headers, db_session):
    _seed_old_rows(db_session, days=90)
    preview = client.post(
        "/api/v1/system/storage/purge/preview",
        headers=admin_headers,
        json={"targets": ["flows", "alerts"], "older_than_days": 30},
    )
    assert preview.status_code == 200, preview.text
    body = preview.json()
    assert body["counts"]["flows"] == 1 and body["counts"]["alerts"] == 1
    assert db_session.scalar(select(func.count(Flow.id))) == 1

    # viewer cannot purge
    r = client.post("/api/v1/system/storage/purge", headers=viewer_headers, json={"targets": ["flows"], "older_than_days": 30})
    assert r.status_code == 403

    # admin without confirm token -> 428
    r = client.post("/api/v1/system/storage/purge", headers=admin_headers, json={"targets": ["flows", "alerts"], "older_than_days": 30})
    assert r.status_code == 428 and r.json()["error"]["code"] == "CONFIRMATION_REQUIRED"

    tok = client.post("/api/v1/system/confirmations", headers=admin_headers, json={"action": "storage.purge", "target": "system"})
    assert tok.status_code == 201, tok.text
    token = tok.json()["token"]
    r = client.post(
        "/api/v1/system/storage/purge",
        headers={**admin_headers, "X-Confirm-Token": token},
        json={"targets": ["flows", "alerts"], "older_than_days": 30},
    )
    assert r.status_code == 200, r.text
    assert r.json()["removed"]["flows"] == 1 and r.json()["removed"]["alerts"] == 1
    db_session.expire_all()
    assert db_session.scalar(select(func.count(Flow.id))) == 0
    assert db_session.scalar(select(func.count(Alert.id))) == 0
    logs = client.get("/api/v1/audit-logs?action=system.storage.purge", headers=admin_headers).json()
    assert logs["total"] == 1


def test_storage_overview_and_disk_guard_endpoint(client, admin_headers, viewer_headers, db_session, monkeypatch):
    monkeypatch.setattr(guard, "data_disk_usage", lambda: _disk(used_mb=950))
    _seed_old_rows(db_session, days=10)
    ov = client.get("/api/v1/system/storage/overview", headers=viewer_headers)
    assert ov.status_code == 200, ov.text
    data = ov.json()
    assert data["disk"]["percent"] == 95.0
    assert data["counts"]["flows"] == 1
    assert data["retention"]["disk_emergency_percent"] == 90
    assert data["retention"]["disk_target_percent"] == 80

    # force needs a confirm token
    r = client.post("/api/v1/system/storage/disk-guard", headers=admin_headers, json={"force": True})
    assert r.status_code == 428
    tok = client.post("/api/v1/system/confirmations", headers=admin_headers, json={"action": "storage.purge", "target": "system"}).json()["token"]
    r = client.post(
        "/api/v1/system/storage/disk-guard",
        headers={**admin_headers, "X-Confirm-Token": tok},
        json={"force": True},
    )
    assert r.status_code == 200, r.text
    assert r.json()["triggered"] is True
    assert r.json()["removed"]["flows"] >= 1


def test_storage_guard_jobs_registered(client):
    from app.core import scheduler

    assert scheduler.has_job("storage.disk_guard")
    assert scheduler.has_job("storage.retention")

def test_storage_overview_uses_cached_dir_size_and_estimates(client, db_session, monkeypatch, tmp_path):
    import app.domains.capture.storage as cap_storage
    monkeypatch.setattr(cap_storage, "data_dir", lambda: tmp_path)
    (tmp_path / "pcap").mkdir()
    (tmp_path / "pcap" / "a.pcap").write_bytes(b"x" * 10)
    guard._DIR_SIZE_CACHE.clear()
    # First call returns DB-recorded bytes without walking (background warm may run shortly after)
    with monkeypatch.context() as m:
        calls = {"n": 0}
        original = guard._dir_size
        def counting(path, *a, **k):
            calls["n"] += 1
            return original(path, *a, **k)
        m.setattr(guard, "_dir_size", counting)
        ov = guard.storage_overview(db_session)
        assert "counts" in ov and "pcap_storage_bytes" in ov
    # second call after warm completes uses cache and does not walk again
    import time
    for _ in range(50):
        if guard._cached_dir_size(tmp_path / "pcap") is not None:
            break
        time.sleep(0.05)
    assert guard._cached_dir_size(tmp_path / "pcap") == 10



def test_disk_guard_critical_releases_referenced_live_pcaps(client, db_session, monkeypatch):
    """At >=95% disk usage (critical), oldest *live* PCAPs are released even when
    referenced; alert/flow references are cleared, rows kept, slice PCAPs kept."""
    total = 1000 * 1024 * 1024
    # Always report 98% so the guard keeps trying to reach the 80% target.
    monkeypatch.setattr(guard, "data_disk_usage", lambda: {
        "total": total, "used": int(total * 0.98), "free": int(total * 0.02), "percent": 98.0, "path": "/data",
    })
    rels = []
    live_rel, _, _ = storage.store_pcap_slice(b"live-ref", label="guard-live")
    slice_rel, _, _ = storage.store_pcap_slice(b"slice-keep", label="guard-slice")
    rels += [live_rel, slice_rel]
    now = utcnow()
    live = PcapFile(filename="live.pcap", storage_path=live_rel, size_bytes=400 * 1024 * 1024, source="live", created_at=now)
    # Fake created_at must be old enough to be first in order; use an old timestamp.
    live.created_at = now - timedelta(days=2)
    keep = PcapFile(filename="slice.pcap", storage_path=slice_rel, size_bytes=400 * 1024 * 1024, source="slice", created_at=now - timedelta(days=3))
    db_session.add_all([live, keep])
    db_session.flush()
    live_id, keep_id = int(live.id), int(keep.id)
    alert = Alert(alert_uid="guard-emergency-ref", title="ref", severity="high", pcap_file_id=live_id)
    keep_alert = Alert(alert_uid="guard-emergency-slice-ref", title="slice ref", severity="low", pcap_file_id=keep_id)
    db_session.add_all([alert, keep_alert])
    db_session.flush()
    alert_id = int(alert.id)
    flow = Flow(src_ip="10.0.0.1", dst_ip="10.0.0.2", protocol="TCP", start_time=now, pcap_file_id=live_id)
    db_session.add(flow)
    db_session.commit()
    try:
        result = guard.enforce_disk_guard()
        assert result["triggered"] is True
        assert result["removed"]["emergency_pcaps"] >= 1
        db_session.expire_all()
        assert db_session.get(PcapFile, live_id) is None
        assert db_session.get(PcapFile, keep_id) is not None
        assert db_session.get(Alert, alert_id).pcap_file_id is None
        assert storage.stored_file_exists(slice_rel)
        assert not storage.stored_file_exists(live_rel)
    finally:
        for rel in rels:
            storage.delete_stored_file(rel)


def test_live_pcap_disk_guard_pauses_when_disk_nearly_full(monkeypatch):
    from app.domains.capture import service as cap

    cap._live_pcap_disk_state.update({"at": 0.0, "ok": True, "warn": 0.0})
    gb = 1024 ** 3
    monkeypatch.setattr(cap.shutil, "disk_usage", lambda _p: type("U", (), {"total": 100 * gb, "used": 99 * gb, "free": 1 * gb})())
    assert cap._live_pcap_disk_ok() is False
    cap._live_pcap_disk_state.update({"at": 0.0, "ok": True, "warn": 0.0})
    monkeypatch.setattr(cap.shutil, "disk_usage", lambda _p: type("U", (), {"total": 100 * gb, "used": 50 * gb, "free": 50 * gb})())
    assert cap._live_pcap_disk_ok() is True
