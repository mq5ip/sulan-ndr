"""Tests for NSS key-log parsing, passive TLS 1.2/1.3 decryption, analyzer
integration, encrypted key storage helpers and schema compatibility."""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, inspect as sa_inspect, select

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_test_support import keylog_text, raw_packets, tls12_streams, tls13_streams  # noqa: E402

from app.core.crypto import decrypt_secret  # noqa: E402
from app.models import Base  # noqa: E402
from app.models.traffic import TlsSessionKey  # noqa: E402
from app.domains.capture import analyzer, demo_pcap, tls_decrypt, tls_fingerprint, tls_keys  # noqa: E402
from app.domains.capture.http_parser import build_http_request, build_http_response  # noqa: E402

CR = "ab" * 32
SECRET48 = "cd" * 48
SECRET32 = "ef" * 32


@pytest.fixture(autouse=True)
def _reset_key_cache():
    tls_keys.invalidate_tls_key_cache()
    yield
    tls_keys.invalidate_tls_key_cache()


def _http_pair(*, host="secure.example.com", filename="encrypted-report.pdf", uri="/download/report.pdf"):
    request = build_http_request("GET", uri, host=host)
    response = build_http_response(
        status=200,
        headers={
            "Content-Type": "application/pdf",
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
        body=demo_pcap._pdf_bytes(),
    )
    return request, response


# ---------------------------------------------------------------------------
# key-log parsing
# ---------------------------------------------------------------------------


def test_parse_keylog_text_accepts_known_labels_comments_bom_and_crlf():
    text = (
        "\ufeff# exported key log\r\n"
        "\r\n"
        f"CLIENT_RANDOM {CR.upper()} {SECRET48.upper()}\r\n"
        f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {CR} {SECRET32}\n"
        f"SERVER_HANDSHAKE_TRAFFIC_SECRET {CR} {SECRET32}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {CR} {SECRET48}\n"
        f"SERVER_TRAFFIC_SECRET_0 {CR} {SECRET32}\n"
        f"EXPORTER_SECRET {CR} {SECRET32}\n"
    )
    parsed = tls_decrypt.parse_keylog_text(text)
    assert parsed.rejected == []
    assert parsed.valid_count == 6
    assert parsed.comment_lines == 1
    assert parsed.blank_lines == 1
    assert parsed.total_lines == 8
    labels = [e.label for e in parsed.entries]
    assert labels == [
        "CLIENT_RANDOM",
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ]
    assert all(e.client_random == CR for e in parsed.entries)
    assert parsed.entries[0].secret_hex == SECRET48
    assert parsed.entries[1].line_no == 4


def test_parse_keylog_text_bytes_input():
    data = f"CLIENT_RANDOM {CR} {SECRET48}\n".encode("utf-8")
    parsed = tls_decrypt.parse_keylog_text(data)
    assert parsed.valid_count == 1
    assert parsed.entries[0].label == "CLIENT_RANDOM"


def test_parse_keylog_text_rejects_bad_lines_without_echoing_secrets():
    bad_secret = "fe" * 48
    text = "\n".join([
        "CLIENT_RANDOM only-two-fields",
        f"UNKNOWN_LABEL {CR} {SECRET48}",
        f"CLIENT_RANDOM {CR[:-2]} {SECRET48}",
        f"CLIENT_RANDOM {CR} {bad_secret[:-4]}",
        f"CLIENT_RANDOM {CR} zz{SECRET48[2:]}",
        f"CLIENT_TRAFFIC_SECRET_0 {CR} {SECRET48[:94]}",
        f"CLIENT_RANDOM {CR} {SECRET48}",
    ])
    parsed = tls_decrypt.parse_keylog_text(text)
    reasons = [(r["line"], r["reason"]) for r in parsed.rejected]
    assert reasons == [
        (1, "malformed_line"),
        (2, "unknown_label"),
        (3, "invalid_client_random"),
        (4, "invalid_secret"),
        (5, "invalid_secret"),
        (6, "invalid_secret"),
    ]
    assert parsed.valid_count == 1
    assert parsed.entries[0].line_no == 7
    blob = repr(parsed.rejected)
    assert bad_secret[:-4] not in blob
    assert SECRET48 not in blob


def test_parse_keylog_text_too_many_lines_raises():
    with pytest.raises(tls_decrypt.KeylogFormatError) as exc:
        tls_decrypt.parse_keylog_text("# c\n" * 501, max_lines=500)
    assert exc.value.reason == "too_many_lines"
    parsed = tls_decrypt.parse_keylog_text("# c\n" * 500, max_lines=500)
    assert parsed.total_lines == 500


# ---------------------------------------------------------------------------
# TLS 1.2 decryption engine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite", [0xC02F, 0xC030, 0xCCA8])
def test_decrypt_tls12_master_secret_all_suites(suite):
    request, response = _http_pair()
    streams = tls12_streams(suite, http_request=request, http_response=response)
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"],
        streams["server_stream"],
        keys=streams["keys"],
    )
    assert result.status == "decrypted"
    assert result.error is None
    assert result.client_plaintext == request
    assert result.server_plaintext == response
    assert result.version_code == 0x0303
    assert result.cipher_suite == suite
    assert result.cipher_name == {
        0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    }[suite]
    assert result.client_random == streams["client_random"].hex()
    assert result.handshake_decrypted == 2
    assert result.app_records_decrypted == 4
    assert result.records_decrypted == 6
    assert result.key_update == 0


def test_decrypt_tls12_wrong_key_reports_failure_without_plaintext():
    request, response = _http_pair()
    streams = tls12_streams(0xC02F, http_request=request, http_response=response)
    wrong = {"CLIENT_RANDOM": "00" * 48}
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=wrong,
    )
    assert result.status == "failed"
    assert result.error == "decrypt_failed"
    assert result.client_plaintext == b""
    assert result.server_plaintext == b""
    assert result.app_records_decrypted == 0


def test_decrypt_tls12_missing_or_empty_key_material():
    request, response = _http_pair()
    streams = tls12_streams(0xC02F, http_request=request, http_response=response)
    empty = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys={},
    )
    assert empty.status == "no_key"
    assert empty.error == "no_key_material"
    only_tls13 = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"],
        streams["server_stream"],
        keys={"CLIENT_TRAFFIC_SECRET_0": SECRET48},
        version=0x0303,
        cipher_suite=0xC02F,
        server_random=streams["server_random"],
    )
    assert only_tls13.status == "failed"
    assert only_tls13.error == "missing_client_random_secret"


def test_decrypt_tls12_unsupported_cbc_suite():
    cr = bytes(range(32))
    sr = bytes(range(32, 64))
    ch = tls_fingerprint.build_client_hello_handshake(
        ciphers=[0x002F], sni="cbc.example.com", supported_versions=(0x0303,), random=cr,
    )
    sh = tls_fingerprint.build_server_hello_handshake(cipher=0x002F, random=sr)
    client_stream = tls_fingerprint.encode_tls_record(22, ch)
    server_stream = tls_fingerprint.encode_tls_record(22, sh)
    result = tls_decrypt.decrypt_tls_streams(
        client_stream, server_stream, keys={"CLIENT_RANDOM": SECRET48},
    )
    assert result.status == "unsupported_cipher"
    assert result.error == "unsupported_cipher_suite"
    assert result.cipher_name == "TLS_RSA_WITH_AES_128_CBC_SHA"
    assert result.client_plaintext == b""


def test_decrypt_tls12_handshake_only_reports_no_app_data():
    streams = tls12_streams(0xC02F, http_request=b"", http_response=b"")
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=streams["keys"],
    )
    assert result.status == "no_app_data"
    assert result.error is None
    assert result.handshake_decrypted == 2
    assert result.app_records_decrypted == 0


# ---------------------------------------------------------------------------
# TLS 1.3 decryption engine
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("suite", [0x1301, 0x1302, 0x1303])
def test_decrypt_tls13_full_keylog(suite):
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(suite, http_request=request, http_response=response)
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=streams["keys"],
    )
    assert result.status == "decrypted"
    assert result.error is None
    assert result.client_plaintext == request
    assert result.server_plaintext == response
    assert result.version_code == 0x0303 + 1
    assert result.cipher_name == {
        0x1301: "TLS_AES_128_GCM_SHA256",
        0x1302: "TLS_AES_256_GCM_SHA384",
        0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    }[suite]
    assert result.client_random == streams["client_random"].hex()
    assert result.handshake_decrypted == 3
    assert result.app_records_decrypted == 4
    assert result.key_update == 0


@pytest.mark.parametrize("suite", [0x1301, 0x1302])
def test_decrypt_tls13_with_only_app_traffic_secrets(suite):
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(suite, http_request=request, http_response=response)
    keys = {
        k: streams["keys"][k]
        for k in ("CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0")
    }
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=keys,
    )
    assert result.status == "decrypted"
    assert result.error is None
    assert result.handshake_decrypted == 0
    assert result.client_plaintext == request
    assert result.server_plaintext == response
    assert result.app_records_decrypted == 4


def test_decrypt_tls13_handshake_secrets_only_fails_missing_app_secret():
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    keys = {
        k: streams["keys"][k]
        for k in ("CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET")
    }
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=keys,
    )
    assert result.status == "failed"
    assert result.error == "missing_app_secret"
    assert result.handshake_decrypted >= 2
    assert result.app_records_decrypted == 0
    assert result.client_plaintext == b""
    assert result.server_plaintext == b""


@pytest.mark.parametrize("suite", [0x1301, 0x1303])
def test_decrypt_tls13_key_update_rotates_server_secret(suite):
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(
        suite, http_request=request, http_response=response, key_update_server=True,
    )
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=streams["keys"],
    )
    assert result.status == "decrypted"
    assert result.error is None
    assert result.key_update == 1
    assert result.client_plaintext == request
    assert result.server_plaintext == response
    assert len(response) > 0


def test_decrypt_tls13_wrong_key_fails():
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    keys = {
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET": "01" * 32,
        "SERVER_HANDSHAKE_TRAFFIC_SECRET": "02" * 32,
        "CLIENT_TRAFFIC_SECRET_0": "03" * 32,
        "SERVER_TRAFFIC_SECRET_0": "04" * 32,
    }
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=keys,
    )
    assert result.status == "failed"
    assert result.error == "decrypt_failed"
    assert result.client_plaintext == b""
    assert result.server_plaintext == b""


def test_decrypt_tls13_missing_traffic_secret_when_keys_irrelevant():
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"],
        streams["server_stream"],
        keys={"EXPORTER_SECRET": SECRET32},
        version=0x0304,
        cipher_suite=0x1301,
    )
    assert result.status == "failed"
    assert result.error == "missing_traffic_secret"


def test_decrypt_streams_garbage_never_raises():
    result = tls_decrypt.decrypt_tls_streams(
        b"not a tls stream at all",
        b"\x16\x03\x03\xff\xff",
        client_random=CR,
        keys={"CLIENT_RANDOM": SECRET48},
        version=0x0303,
        cipher_suite=0xC02F,
        server_random=bytes(32),
    )
    assert result.status in ("failed", "no_app_data")
    assert result.client_plaintext == b""
    assert result.server_plaintext == b""
    unsupported_version = tls_decrypt.decrypt_tls_streams(
        b"", b"", client_random=CR, keys={"CLIENT_RANDOM": SECRET48}, version=0x0200, cipher_suite=0xC02F,
    )
    assert unsupported_version.status == "unsupported_version"
    assert unsupported_version.error == "unsupported_tls_version"


def test_decrypt_crypto_unavailable_degrades(monkeypatch):
    request, response = _http_pair()
    streams = tls12_streams(0xC02F, http_request=request, http_response=response)
    monkeypatch.setattr(tls_decrypt, "_AESGCM", None)
    assert tls_decrypt.crypto_available() is False
    result = tls_decrypt.decrypt_tls_streams(
        streams["client_stream"], streams["server_stream"], keys=streams["keys"],
    )
    assert result.status == "failed"
    assert result.error == "crypto_unavailable"


# ---------------------------------------------------------------------------
# analyzer integration
# ---------------------------------------------------------------------------


def test_analyzer_decrypts_tls13_http_carves_file_and_keeps_tls_metadata():
    request, response = _http_pair(host="secure.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    base = datetime(2026, 2, 3, 4, 5, 6, tzinfo=timezone.utc)
    packets = raw_packets(
        streams["client_stream"], streams["server_stream"],
        base_time=base, server_port=8443,
    )
    cr = streams["client_random"].hex()
    result = analyzer.analyze_raw_packets(packets, tls_keys={cr: streams["keys"]})
    assert len(result.flows) == 1
    flow = result.flows[0]
    assert flow.app_protocol == "HTTP"
    assert flow.protocol == "TCP"
    assert flow.bytes_total == sum(len(p.data) for p in packets)
    assert flow.http is not None
    assert flow.http["host"] == "secure.example.com"
    assert flow.http["uri"] == "/download/report.pdf"
    assert flow.http["status_code"] == 200
    assert flow.tls is not None
    assert flow.tls.sni == "tls13.example.com"
    assert flow.tls.decrypt_status == "decrypted"
    assert flow.tls.decrypted_protocol == "HTTP"
    assert flow.tls.decrypt_error is None
    assert flow.tls.client_random == cr
    assert flow.meta["tls"]["decrypt_status"] == "decrypted"
    assert flow.meta["tls"]["decrypted"] is True
    assert flow.meta["tls"]["inner_protocol"] == "HTTP"
    assert flow.meta["tls"]["sni"] == "tls13.example.com"
    assert flow.meta["tls"]["ja3"] and flow.meta["tls"]["ja4"]
    assert len(flow.files) == 1
    f = flow.files[0]
    assert f.filename == "encrypted-report.pdf"
    assert f.data == demo_pcap._pdf_bytes()
    assert f.source_protocol == "HTTP"
    assert f.direction == "download"
    assert f.extension == "pdf"


def test_analyzer_decrypts_tls12_sqli_request_and_keeps_attack_flags():
    body = b"username=admin' OR '1'='1&password=wrong"
    request = build_http_request(
        "POST", "/login", host="vuln.example.com",
        headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body,
    )
    response = build_http_response(status=200, headers={"Content-Type": "text/html"}, body=b"<html>ok</html>")
    streams = tls12_streams(0xC02F, http_request=request, http_response=response)
    packets = raw_packets(streams["client_stream"], streams["server_stream"], server_port=8443)
    cr = streams["client_random"].hex()
    result = analyzer.analyze_raw_packets(packets, tls_key_resolver=lambda random_hex: streams["keys"])
    assert len(result.flows) == 1
    flow = result.flows[0]
    assert flow.app_protocol == "HTTP"
    assert flow.tls is not None and flow.tls.decrypt_status == "decrypted"
    assert flow.meta["tls"]["decrypt_status"] == "decrypted"
    assert "sqli" in flow.meta.get("attack_flags", [])
    assert flow.risk_score >= 35
    assert flow.http is not None and flow.http["method"] == "POST"
    assert flow.meta["tls"]["sni"] == "secure.example.com"
    assert cr


def test_analyzer_without_key_keeps_tls_and_reports_no_key():
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    packets = raw_packets(streams["client_stream"], streams["server_stream"])
    result = analyzer.analyze_raw_packets(packets)
    assert len(result.flows) == 1
    flow = result.flows[0]
    assert flow.app_protocol == "TLS"
    assert flow.http is None
    assert flow.files == []
    assert flow.tls is not None
    assert flow.tls.decrypt_status == "no_key"
    assert flow.tls.decrypt_error == "no_key_material"
    assert flow.tls.decrypted_protocol is None
    assert flow.meta["tls"]["decrypt_status"] == "no_key"
    assert flow.meta["tls"]["decrypted"] is False
    assert flow.meta["tls"]["inner_protocol"] is None


def test_analyzer_wrong_key_reports_failed():
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    packets = raw_packets(streams["client_stream"], streams["server_stream"])
    cr = streams["client_random"].hex()
    wrong = {"CLIENT_HANDSHAKE_TRAFFIC_SECRET": "01" * 32, "SERVER_TRAFFIC_SECRET_0": "02" * 32}
    result = analyzer.analyze_raw_packets(packets, tls_keys={cr: wrong})
    flow = result.flows[0]
    assert flow.app_protocol == "TLS"
    assert flow.tls is not None
    assert flow.tls.decrypt_status == "failed"
    assert flow.tls.decrypt_error == "decrypt_failed"
    assert flow.tls.decrypted_protocol is None
    assert flow.meta["tls"]["decrypted"] is False
    assert flow.files == []


def test_analyzer_unsupported_cipher_reported():
    cr = bytes(range(32))
    sr = bytes(range(32, 64))
    ch = tls_fingerprint.build_client_hello_handshake(
        ciphers=[0x002F], sni="cbc.example.com", supported_versions=(0x0303,), random=cr,
    )
    sh = tls_fingerprint.build_server_hello_handshake(cipher=0x002F, random=sr)
    client_stream = tls_fingerprint.encode_tls_record(22, ch)
    server_stream = tls_fingerprint.encode_tls_record(22, sh)
    packets = raw_packets(client_stream, server_stream, server_port=443)
    result = analyzer.analyze_raw_packets(
        packets, tls_keys={cr.hex(): {"CLIENT_RANDOM": SECRET48}},
    )
    flow = result.flows[0]
    assert flow.app_protocol == "TLS"
    assert flow.tls is not None
    assert flow.tls.decrypt_status == "unsupported_cipher"
    assert flow.tls.decrypt_error == "unsupported_cipher_suite"
    assert flow.tls.decrypted_protocol is None
    assert flow.meta["tls"]["decrypt_status"] == "unsupported_cipher"


def test_analyzer_crypto_unavailable_does_not_break_flow(monkeypatch):
    request, response = _http_pair(host="tls13.example.com")
    streams = tls13_streams(0x1301, http_request=request, http_response=response)
    packets = raw_packets(streams["client_stream"], streams["server_stream"])
    cr = streams["client_random"].hex()
    monkeypatch.setattr(tls_decrypt, "_AESGCM", None)
    result = analyzer.analyze_raw_packets(packets, tls_keys={cr: streams["keys"]})
    assert len(result.flows) == 1
    flow = result.flows[0]
    assert flow.app_protocol == "TLS"
    assert flow.tls is not None
    assert flow.tls.decrypt_status == "failed"
    assert flow.tls.decrypt_error == "crypto_unavailable"


# ---------------------------------------------------------------------------
# encrypted key store + cache
# ---------------------------------------------------------------------------


def test_key_store_encrypts_secret_and_cache_tracks_db_changes(db_session):
    parsed = tls_decrypt.parse_keylog_text(
        f"CLIENT_RANDOM {CR} {SECRET48}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {CR} {SECRET32}\n"
    )
    summary = tls_keys.import_keylog_entries(db_session, parsed, source="unit.log", user_id=7)
    assert summary["imported"] == 2 and summary["updated"] == 0 and summary["duplicates"] == 0
    db_session.commit()
    rows = db_session.execute(select(TlsSessionKey).order_by(TlsSessionKey.id)).scalars().all()
    assert len(rows) == 2
    for row in rows:
        assert row.created_by == 7
        assert row.source == "unit.log"
        assert row.secret_encrypted != SECRET48 and SECRET48 not in row.secret_encrypted
        assert SECRET32 not in row.secret_encrypted
    assert decrypt_secret(rows[0].secret_encrypted) == SECRET48
    assert decrypt_secret(rows[1].secret_encrypted) == SECRET32

    mapping = tls_keys.get_tls_key_map(db_session)
    assert mapping == {CR: {"CLIENT_RANDOM": SECRET48, "CLIENT_TRAFFIC_SECRET_0": SECRET32}}

    # Out-of-band insert from another transaction must be visible via signature check
    other_cr = "12" * 32
    db_session.add(TlsSessionKey(label="CLIENT_RANDOM", client_random=other_cr, secret_encrypted=tls_keys.encrypt_secret("34" * 48)))
    db_session.commit()
    mapping2 = tls_keys.get_tls_key_map(db_session)
    assert other_cr in mapping2 and mapping2[other_cr]["CLIENT_RANDOM"] == "34" * 48

    # Re-import identical secret counts as duplicate; changed secret updates in place
    dup = tls_keys.import_keylog_entries(db_session, parsed)
    assert dup["duplicates"] == 2 and dup["updated"] == 0 and dup["imported"] == 0
    changed = tls_decrypt.parse_keylog_text(f"CLIENT_RANDOM {CR} {SECRET48}\n")
    changed.entries[0].secret_hex = "56" * 48
    upd = tls_keys.import_keylog_entries(db_session, changed)
    assert upd["updated"] == 1 and upd["duplicates"] == 0 and upd["imported"] == 0
    db_session.commit()
    assert tls_keys.get_tls_key_map(db_session)[CR]["CLIENT_RANDOM"] == "56" * 48

    # mark_keys_used updates last_used_at on matching rows
    touched = tls_keys.mark_keys_used(db_session, [CR.upper(), other_cr])
    db_session.commit()
    # Both label rows for CR plus the single row for other_cr are touched
    assert touched == 3
    for row in db_session.execute(select(TlsSessionKey)).scalars().all():
        assert row.last_used_at is not None

    # delete invalidates the cached map
    assert tls_keys.delete_key(db_session, rows[0].id) is True
    db_session.commit()
    mapping3 = tls_keys.get_tls_key_map(db_session)
    assert CR in mapping3 and "CLIENT_RANDOM" not in mapping3[CR]


# ---------------------------------------------------------------------------
# schema compatibility + capability flag
# ---------------------------------------------------------------------------


def test_metadata_contains_tls_session_keys_table():
    assert "tls_session_keys" in Base.metadata.tables
    assert len(Base.metadata.tables) == 62
    cols = set(Base.metadata.tables["tls_session_keys"].columns.keys())
    assert {
        "id", "label", "client_random", "secret_encrypted", "source",
        "created_by", "created_at", "updated_at", "last_used_at",
    } <= cols
    tls_cols = set(Base.metadata.tables["tls_sessions"].columns.keys())
    assert {"decrypt_status", "decrypted_protocol", "decrypt_error"} <= tls_cols


def test_ensure_schema_compat_adds_tls_decrypt_columns_and_table(pg_database_url, monkeypatch):
    from app.core import db as db_module

    # A legacy PostgreSQL schema: only the original tls_sessions columns exist.
    engine = create_engine(pg_database_url, future=True)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE tls_sessions (id SERIAL PRIMARY KEY, flow_id INTEGER, sni VARCHAR(255))"
        )
        conn.exec_driver_sql(
            "INSERT INTO tls_sessions (flow_id, sni) VALUES (NULL, 'legacy.example.com')"
        )
    monkeypatch.setattr(db_module, "engine", engine)
    try:
        db_module._ensure_schema_compat()
        insp = sa_inspect(engine)
        cols = {c["name"] for c in insp.get_columns("tls_sessions")}
        assert {"decrypt_status", "decrypted_protocol", "decrypt_error"} <= cols
        assert "tls_session_keys" in insp.get_table_names()
        with engine.connect() as conn:
            row = conn.exec_driver_sql(
                "SELECT decrypt_status, decrypted_protocol, decrypt_error "
                "FROM tls_sessions WHERE sni = 'legacy.example.com'"
            ).one()
        assert tuple(row) == ("not_attempted", None, None)
        # Idempotent on a second startup
        db_module._ensure_schema_compat()
        insp2 = sa_inspect(engine)
        assert "tls_session_keys" in insp2.get_table_names()
        key_cols = {c["name"] for c in insp2.get_columns("tls_session_keys")}
        assert {"label", "client_random", "secret_encrypted"} <= key_cols
    finally:
        engine.dispose()


def test_system_info_features_exposes_tls_decrypt(client, viewer_headers, monkeypatch):
    from app.domains.system import info

    resp = client.get("/api/v1/system/info", headers=viewer_headers)
    assert resp.status_code == 200
    body = resp.json()
    features = body["features"]
    assert features["tls_decrypt"] is True
    assert features["tls_decrypt"] is body["capabilities"]["tls_cert_parse"]["available"]

    def failing_import(name):
        raise RuntimeError("exploded")

    monkeypatch.setattr(info, "importlib", SimpleNamespace(import_module=failing_import))
    resp2 = client.get("/api/v1/system/info", headers=viewer_headers)
    assert resp2.status_code == 200
    assert resp2.json()["features"]["tls_decrypt"] is False

def test_ensure_schema_compat_adds_flows_mac_columns(pg_database_url, monkeypatch):
    from app.core import db as db_module

    engine = create_engine(pg_database_url, future=True)
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "CREATE TABLE flows (id SERIAL PRIMARY KEY, src_ip VARCHAR(64) NOT NULL, dst_ip VARCHAR(64) NOT NULL)"
        )
        conn.exec_driver_sql("INSERT INTO flows (src_ip, dst_ip) VALUES ('10.0.0.1', '10.0.0.2')")
    monkeypatch.setattr(db_module, "engine", engine)
    try:
        db_module._ensure_schema_compat()
        insp = sa_inspect(engine)
        cols = {c["name"]: c for c in insp.get_columns("flows")}
        assert {"src_mac", "dst_mac"} <= set(cols)
        assert cols["src_mac"]["nullable"] is True and cols["dst_mac"]["nullable"] is True
        with engine.connect() as conn:
            row = conn.exec_driver_sql("SELECT src_mac, dst_mac FROM flows").one()
        assert tuple(row) == (None, None)
        db_module._ensure_schema_compat()  # idempotent
    finally:
        engine.dispose()

