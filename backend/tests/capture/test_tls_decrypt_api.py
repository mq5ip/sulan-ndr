"""API tests for TLS key-log import/list/delete and end-to-end passive decryption."""
from __future__ import annotations

import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_test_support import keylog_text, raw_packets, tls13_streams  # noqa: E402

from app.core.crypto import decrypt_secret  # noqa: E402
from app.core.db import session_scope  # noqa: E402
from app.models.auth import AuditLog  # noqa: E402
from app.models.traffic import TlsSession, TlsSessionKey  # noqa: E402
from app.domains.capture import demo_pcap, tls_decrypt, tls_keys  # noqa: E402
from app.domains.capture.http_parser import build_http_request, build_http_response  # noqa: E402
from app.domains.capture.pcap_io import build_pcap_bytes  # noqa: E402

API = "/api/v1"
KEYS_URL = f"{API}/capture/tls/keys"
IMPORT_URL = f"{KEYS_URL}/import"
CR = "ab" * 32
SECRET48 = "cd" * 48
SECRET32 = "ef" * 32


@pytest.fixture(autouse=True)
def _reset_key_cache():
    tls_keys.invalidate_tls_key_cache()
    yield
    tls_keys.invalidate_tls_key_cache()


def _valid_keylog(cr: str = CR) -> str:
    return (
        "# test keylog\n"
        f"CLIENT_RANDOM {cr} {SECRET48}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {cr} {SECRET32}\n"
    )


def _upload_keylog(client, headers, text: str, filename: str = "session.log"):
    return client.post(
        IMPORT_URL,
        headers=headers,
        files={"file": (filename, text.encode("utf-8"), "text/plain")},
    )


def _post_text(client, headers, text: str | bytes):
    merged = {**headers, "Content-Type": "text/plain"}
    data = text.encode("utf-8") if isinstance(text, str) else text
    return client.post(IMPORT_URL, headers=merged, content=data)


def test_tls_key_api_rbac_import_redaction_and_audit(
    client, users, admin_headers, analyst_headers, viewer_headers, db_session,
):
    keylog = _valid_keylog()

    assert _upload_keylog(client, {}, keylog).status_code == 401
    assert client.get(KEYS_URL).status_code == 401
    assert _upload_keylog(client, viewer_headers, keylog).status_code == 403
    assert _upload_keylog(client, analyst_headers, keylog).status_code == 403
    assert client.delete(KEYS_URL, headers=analyst_headers).status_code == 403
    assert client.delete(KEYS_URL, headers=viewer_headers).status_code == 403

    resp = _upload_keylog(client, admin_headers, keylog, filename="../../private/session.log")
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["imported"] == 2
    assert body["updated"] == 0
    assert body["duplicates"] == 0
    assert body["rejected"] == 0
    assert body["valid"] == 2
    assert body["total_lines"] == 3
    assert SECRET48 not in resp.text and SECRET32 not in resp.text

    rows = db_session.execute(select(TlsSessionKey).order_by(TlsSessionKey.id)).scalars().all()
    assert len(rows) == 2
    assert {r.label for r in rows} == {"CLIENT_RANDOM", "CLIENT_TRAFFIC_SECRET_0"}
    for row in rows:
        assert row.client_random == CR
        assert row.source == "session.log"
        assert row.created_by == users["admin"].id
        assert SECRET48 not in row.secret_encrypted and SECRET32 not in row.secret_encrypted
        assert row.secret_encrypted not in (SECRET48, SECRET32)
    by_label = {r.label: r for r in rows}
    assert decrypt_secret(by_label["CLIENT_RANDOM"].secret_encrypted) == SECRET48
    assert decrypt_secret(by_label["CLIENT_TRAFFIC_SECRET_0"].secret_encrypted) == SECRET32

    list_resp = client.get(KEYS_URL, headers=viewer_headers)
    assert list_resp.status_code == 200
    listing = list_resp.json()
    assert listing["total"] == 2
    assert listing["page"] == 1 and listing["page_size"] == 20
    expected_fields = {"id", "label", "client_random", "source", "created_by", "created_at", "last_used_at"}
    for item in listing["items"]:
        assert set(item) == expected_fields
        assert item["client_random"] == CR
        assert item["source"] == "session.log"
    assert SECRET48 not in list_resp.text and SECRET32 not in list_resp.text
    filtered = client.get(KEYS_URL, params={"label": "CLIENT_TRAFFIC_SECRET_0"}, headers=viewer_headers).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["label"] == "CLIENT_TRAFFIC_SECRET_0"

    audits = db_session.execute(
        select(AuditLog).where(AuditLog.action == "capture.tls_key.import")
    ).scalars().all()
    assert len(audits) == 1
    audit = audits[0]
    assert audit.resource_type == "tls_key"
    assert audit.username == "t_admin"
    assert audit.detail["source"] == "session.log"
    assert audit.detail["imported"] == 2
    assert SECRET48 not in str(audit.detail) and SECRET32 not in str(audit.detail)

    first = rows[0]
    assert client.delete(f"{KEYS_URL}/{first.id}", headers=viewer_headers).status_code == 403
    assert client.delete(f"{KEYS_URL}/{first.id}", headers=analyst_headers).status_code == 403
    delete_resp = client.delete(f"{KEYS_URL}/{first.id}", headers=admin_headers)
    assert delete_resp.status_code == 204
    assert client.delete(f"{KEYS_URL}/{first.id}", headers=admin_headers).status_code == 404

    del_audits = db_session.execute(
        select(AuditLog).where(AuditLog.action == "capture.tls_key.delete")
    ).scalars().all()
    assert len(del_audits) == 1
    assert str(del_audits[0].resource_id) == str(first.id)
    assert del_audits[0].detail["label"] == first.label
    assert SECRET48 not in str(del_audits[0].detail) and SECRET32 not in str(del_audits[0].detail)

    clear_resp = client.delete(KEYS_URL, headers=admin_headers)
    assert clear_resp.status_code == 200
    assert clear_resp.json() == {"deleted": 1}
    clear_audits = db_session.execute(
        select(AuditLog).where(AuditLog.action == "capture.tls_key.clear")
    ).scalars().all()
    assert len(clear_audits) == 1
    assert clear_audits[0].detail == {"deleted": 1}
    assert client.get(KEYS_URL, headers=viewer_headers).json()["total"] == 0


def test_tls_key_import_duplicates_updates_and_raw_text(
    client, admin_headers, viewer_headers, db_session,
):
    keylog = _valid_keylog()
    first = _post_text(client, admin_headers, keylog)
    assert first.status_code == 200, first.text
    assert first.json()["imported"] == 2
    rows = db_session.execute(select(TlsSessionKey)).scalars().all()
    assert {r.source for r in rows} == {"api:text"}

    dup = _upload_keylog(client, admin_headers, keylog, filename="again.log")
    assert dup.status_code == 200
    assert dup.json()["imported"] == 0
    assert dup.json()["duplicates"] == 2
    assert dup.json()["updated"] == 0

    new_secret = "90" * 48
    updated = _upload_keylog(
        client, admin_headers, f"CLIENT_RANDOM {CR} {new_secret}\n", filename="rotated.log",
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["updated"] == 1
    assert updated.json()["imported"] == 0
    assert updated.json()["duplicates"] == 0
    assert new_secret not in updated.text
    db_session.expire_all()
    row = db_session.execute(
        select(TlsSessionKey).where(TlsSessionKey.label == "CLIENT_RANDOM")
    ).scalar_one()
    assert decrypt_secret(row.secret_encrypted) == new_secret
    assert row.source == "rotated.log"
    listing = client.get(KEYS_URL, headers=viewer_headers).json()
    assert listing["total"] == 2


def test_tls_key_import_validation_and_limits(client, admin_headers, viewer_headers, monkeypatch):
    bad_secret = "fe" * 48
    mixed = f"CLIENT_RANDOM only-two\nCLIENT_RANDOM {CR} {SECRET48}\nUNKNOWN {CR} {bad_secret}\n"
    resp = _post_text(client, admin_headers, mixed)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["imported"] == 1 and body["rejected"] == 2
    assert body["rejected_lines"] == [
        {"line": 1, "reason": "malformed_line"},
        {"line": 3, "reason": "unknown_label"},
    ]
    assert bad_secret not in resp.text

    all_bad = f"UNKNOWN_LABEL {CR} {bad_secret}\nCLIENT_RANDOM short {bad_secret}\n"
    bad_resp = _post_text(client, admin_headers, all_bad)
    assert bad_resp.status_code == 422
    err = bad_resp.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert err["details"][0]["reason"] == "no_valid_entries"
    assert err["details"][0]["rejected"] == 2
    assert len(err["details"][0]["rejected_lines"]) == 2
    assert bad_secret not in bad_resp.text

    empty = _post_text(client, admin_headers, b"")
    assert empty.status_code == 422
    whitespace = _post_text(client, admin_headers, b"  \n\n # only comment\n")
    assert whitespace.status_code == 422
    assert whitespace.json()["error"]["details"][0]["reason"] == "no_valid_entries"

    non_utf8 = _post_text(client, admin_headers, b"\xff\xfe\x00bad")
    assert non_utf8.status_code == 422
    assert non_utf8.json()["error"]["details"][0]["reason"] == "invalid_encoding"

    too_many = _post_text(client, admin_headers, "# comment\n" * 5001)
    assert too_many.status_code == 422
    assert too_many.json()["error"]["details"][0]["reason"] == "too_many_lines"

    missing_file = client.post(IMPORT_URL, headers=admin_headers, files={"other": ("x.txt", b"x", "text/plain")})
    assert missing_file.status_code == 422

    monkeypatch.setattr(tls_decrypt, "MAX_KEYLOG_BYTES", 40)
    raw_too_big = _post_text(client, admin_headers, f"CLIENT_RANDOM {CR} {SECRET48}\n")
    assert raw_too_big.status_code == 413
    assert raw_too_big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert raw_too_big.json()["error"]["details"]["max_bytes"] == 40
    mp_too_big = _upload_keylog(client, admin_headers, f"CLIENT_RANDOM {CR} {SECRET48}\n")
    assert mp_too_big.status_code == 413
    assert mp_too_big.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"
    monkeypatch.undo()
    # Only the one valid entry imported at the start of this test exists
    assert client.get(KEYS_URL, headers=viewer_headers).json()["total"] == 1


def test_tls_key_clear_invalidates_key_map_cache(client, admin_headers, db_session):
    resp = _upload_keylog(client, admin_headers, _valid_keylog())
    assert resp.status_code == 200
    with session_scope() as db:
        mapping = tls_keys.get_tls_key_map(db)
        assert mapping[CR] == {"CLIENT_RANDOM": SECRET48, "CLIENT_TRAFFIC_SECRET_0": SECRET32}
    cleared = client.delete(KEYS_URL, headers=admin_headers)
    assert cleared.status_code == 200 and cleared.json() == {"deleted": 2}
    with session_scope() as db:
        assert tls_keys.get_tls_key_map(db) == {}
    # Direct import helper also refreshes the cache
    with session_scope() as db:
        parsed = tls_decrypt.parse_keylog_text(_valid_keylog())
        tls_keys.import_keylog_entries(db, parsed)
        assert CR in tls_keys.get_tls_key_map(db)
    assert client.delete(KEYS_URL, headers=admin_headers).json() == {"deleted": 2}


def test_tls_decrypt_end_to_end_replay_api(client, admin_headers, analyst_headers, viewer_headers, db_session):
    request = build_http_request("GET", "/download/report.pdf", host="secure.example.com")
    response = build_http_response(
        status=200,
        headers={
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="encrypted-report.pdf"',
        },
        body=demo_pcap._pdf_bytes(),
    )
    streams = tls13_streams(0x1301, sni="tls13.example.com", http_request=request, http_response=response)
    base = datetime.now(timezone.utc) - timedelta(seconds=20)
    packets = raw_packets(streams["client_stream"], streams["server_stream"], base_time=base, server_port=8443)
    pcap_bytes = build_pcap_bytes(packets)
    cr = streams["client_random"].hex()

    upload = client.post(
        f"{API}/capture/pcaps",
        headers=analyst_headers,
        files={"file": ("tls13-session.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"description": "tls13 decrypt e2e"},
    )
    assert upload.status_code == 201, upload.text
    pcap_id = upload.json()["id"]

    keylog = keylog_text(streams["client_random"], streams["keys"])
    imp = _upload_keylog(client, admin_headers, keylog, filename="sslkeylog-tls13.log")
    assert imp.status_code == 200, imp.text
    assert imp.json()["imported"] == 4
    for secret in streams["keys"].values():
        assert secret not in imp.text

    task = client.post(
        f"{API}/capture/tasks",
        headers=analyst_headers,
        json={"name": "TLS decrypt replay", "mode": "replay", "pcap_file_id": pcap_id, "auto_start": True},
    )
    assert task.status_code == 201, task.text
    task_body = task.json()
    assert task_body["status"] == "completed", task_body
    assert task_body["flows_parsed"] == 1

    tls_resp = client.get(
        f"{API}/capture/tls",
        params={"page_size": 50, "sni": "tls13.example.com"},
        headers=viewer_headers,
    )
    assert tls_resp.status_code == 200, tls_resp.text
    tls_items = tls_resp.json()["items"]
    assert len(tls_items) == 1
    sess = tls_items[0]
    assert sess["sni"] == "tls13.example.com"
    assert sess["decrypt_status"] == "decrypted"
    assert sess["decrypted_protocol"] == "HTTP"
    assert sess["decrypt_error"] is None
    assert sess["ja3"] and sess["ja4"]
    detail = client.get(f"{API}/capture/tls/{sess['id']}", headers=viewer_headers)
    assert detail.status_code == 200
    assert detail.json()["decrypt_status"] == "decrypted"
    assert detail.json()["decrypted_protocol"] == "HTTP"

    flows_resp = client.get(
        f"{API}/capture/flows",
        params={"app_protocol": "HTTP", "include_meta": "true", "page_size": 50, "q": "secure.example.com"},
        headers=viewer_headers,
    )
    assert flows_resp.status_code == 200, flows_resp.text
    flows = flows_resp.json()["items"]
    assert flows_resp.json()["total"] == 1
    flow = flows[0]
    assert flow["app_protocol"] == "HTTP"
    assert flow["http"]["host"] == "secure.example.com"
    assert flow["http"]["status_code"] == 200
    assert flow["metadata"]["tls"]["decrypt_status"] == "decrypted"
    assert flow["metadata"]["tls"]["decrypted"] is True
    assert flow["metadata"]["tls"]["inner_protocol"] == "HTTP"
    assert flow["metadata"]["tls"]["sni"] == "tls13.example.com"
    assert "decrypt_status" in flow["metadata"]["tls"]
    assert "http" in flow["metadata"]
    # The raw decrypted body must not be persisted anywhere in the flow metadata
    assert "%PDF" not in str(flow["http"]) and "%PDF" not in str(flow["metadata"])

    files_resp = client.get(
        f"{API}/capture/files",
        params={"filename": "encrypted-report.pdf", "page_size": 50},
        headers=viewer_headers,
    )
    assert files_resp.status_code == 200, files_resp.text
    files_body = files_resp.json()
    assert files_body["total"] == 1
    fitem = files_body["items"][0]
    assert "storage_path" not in fitem
    pdf_bytes = demo_pcap._pdf_bytes()
    assert fitem["sha256"] == hashlib.sha256(pdf_bytes).hexdigest()
    assert fitem["filename"] == "encrypted-report.pdf"
    assert fitem["source_protocol"] == "HTTP"
    assert client.get(f"{API}/capture/files/{fitem['id']}/download", headers=viewer_headers).status_code == 403
    dl = client.get(f"{API}/capture/files/{fitem['id']}/download", headers=analyst_headers)
    assert dl.status_code == 200
    assert dl.content == pdf_bytes
    assert "attachment" in dl.headers.get("content-disposition", "").lower()
    assert dl.headers.get("x-content-type-options", "").lower() == "nosniff"

    db_session.expire_all()
    rows = db_session.execute(select(TlsSessionKey).where(TlsSessionKey.client_random == cr)).scalars().all()
    assert len(rows) == 4
    assert all(r.last_used_at is not None for r in rows)

    # Clearing the keys means the same capture decrypts no more: replay again
    cleared = client.delete(KEYS_URL, headers=admin_headers)
    assert cleared.status_code == 200 and cleared.json() == {"deleted": 4}
    task2 = client.post(
        f"{API}/capture/tasks",
        headers=analyst_headers,
        json={"name": "TLS decrypt replay 2", "mode": "replay", "pcap_file_id": pcap_id, "auto_start": True},
    )
    assert task2.status_code == 201, task2.text
    assert task2.json()["status"] == "completed"
    tls_after = client.get(
        f"{API}/capture/tls",
        params={"page_size": 50, "sni": "tls13.example.com"},
        headers=viewer_headers,
    ).json()
    assert tls_after["total"] == 2
    newest = max(tls_after["items"], key=lambda item: item["id"])
    assert newest["decrypt_status"] == "no_key"
    assert newest["decrypted_protocol"] is None
    assert newest["decrypt_error"] == "no_key_material"
    assert newest["ja3"] and newest["ja4"]

    flows_after = client.get(
        f"{API}/capture/flows",
        params={"app_protocol": "HTTP", "page_size": 50, "q": "secure.example.com"},
        headers=viewer_headers,
    ).json()
    assert flows_after["total"] == 1
    files_after = client.get(
        f"{API}/capture/files",
        params={"filename": "encrypted-report.pdf", "page_size": 50},
        headers=viewer_headers,
    ).json()
    assert files_after["total"] == 1
    # The new TLS flow is still recorded with TLS metadata even though it was not decrypted
    tls_flows = client.get(
        f"{API}/capture/flows",
        params={"app_protocol": "TLS", "include_meta": "true", "page_size": 50, "q": "tls13.example.com"},
        headers=viewer_headers,
    ).json()
    assert tls_flows["total"] >= 1
    latest_tls_flow = max(tls_flows["items"], key=lambda item: item["id"])
    assert latest_tls_flow["metadata"]["tls"]["decrypt_status"] == "no_key"
