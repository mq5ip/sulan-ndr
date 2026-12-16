"""Demo PCAP generator tests (packet coverage, determinism, round-trip, CLI)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

from app.domains.capture import demo_pcap
from app.domains.capture.analyzer import analyze_capture_bytes
from app.domains.capture.file_carver import hashes
from app.domains.capture.packet import parse_frame
from app.domains.capture.pcap_io import pcap_format, read_pcap_bytes, validate_pcap

BASE = datetime(2025, 2, 3, 4, 5, 6, tzinfo=timezone.utc)


def test_generate_demo_packets_shape():
    packets = demo_pcap.generate_demo_packets(base_time=BASE)
    assert len(packets) == 150
    assert all(p.link_type == 1 for p in packets)
    assert all(len(p.data) >= 14 for p in packets)
    # strictly non-decreasing timestamps that start right after the base time
    assert packets[0].ts > BASE
    assert all(a.ts <= b.ts for a, b in zip(packets, packets[1:]))
    assert (packets[-1].ts - BASE).total_seconds() < 15
    # every frame parses as one of the modelled protocols
    protocols = {parse_frame(p.data, p.ts).protocol for p in packets}
    assert {"TCP", "UDP", "ICMP"} <= protocols
    # timestamps are deterministic for a fixed base time and protocol mix is stable
    again = demo_pcap.generate_demo_packets(base_time=BASE)
    assert [p.ts for p in packets] == [p.ts for p in again]
    assert [len(p.data) for p in packets] == [len(p.data) for p in again]
    assert [parse_frame(p.data, p.ts).protocol for p in packets] == [parse_frame(p.data, p.ts).protocol for p in again]


def test_demo_default_time_is_recent():
    before = datetime.now(timezone.utc)
    packets = demo_pcap.generate_demo_packets()
    after = datetime.now(timezone.utc)
    assert packets[0].ts >= before - timedelta(seconds=125)
    assert packets[-1].ts <= after
    # the demo is anchored about two minutes in the past so it always falls into a 24h window
    assert 0 <= (before - packets[-1].ts).total_seconds() < 125


def test_demo_pcap_bytes_roundtrip():
    data = demo_pcap.generate_demo_pcap_bytes(base_time=BASE)
    assert pcap_format(data) == "pcap"
    summary = validate_pcap(data)
    assert summary.packet_count == 150 and summary.link_type == 1 and summary.format == "pcap"
    parsed = read_pcap_bytes(data)
    src = demo_pcap.generate_demo_packets(base_time=BASE)
    assert [len(p.data) for p in parsed] == [len(p.data) for p in src]
    assert [p.ts for p in parsed] == [p.ts for p in src]
    assert summary.start_time == parsed[0].ts and summary.end_time == parsed[-1].ts


def test_demo_pcap_covers_all_required_scenarios():
    data = demo_pcap.generate_demo_pcap_bytes(base_time=BASE)
    result = analyze_capture_bytes(data)
    apps = {f.app_protocol for f in result.flows}
    assert {"HTTP", "DNS", "TLS", "SMTP", "FTP", "FTP-DATA", "SMB", "Modbus", "MQTT", "SSH", "ICMP"} <= apps
    # attack payloads
    flags = set()
    for f in result.flows:
        flags.update(f.meta.get("attack_flags") or [])
        flags.update(f.meta.get("risk_flags") or [])
        flags.update(f.meta.get("ics_flags") or [])
        for d in f.dns:
            flags.update(d.threat_flags or [])
    for expected in ("sqli", "executable_transfer", "suspicious_file", "executable_attachment", "cleartext_credentials", "ics_write_operation", "suspicious_mqtt_topic", "weak_protocol", "self_signed_cert", "expired_cert", "suspicious_sni_tld", "suspicious_tld", "txt_query", "dga_like", "nxdomain"):
        assert expected in flags, expected
    # recovered files: PDF download, PE upload, SMTP PDF + EXE, FTP ZIP
    names = sorted(f.filename for fl in result.flows for f in fl.files)
    assert set(names) == {"invoice.pdf", "quarterly-report.pdf", "report.zip", "shipping_update.exe", "evil.exe"}
    assert len(names) == 5
    # suspicious TLS present with a public C2 destination
    tls = [f for f in result.flows if f.app_protocol == "TLS"]
    assert any(f.direction == "outbound" and f.tls and f.tls.sni == "update-login.top" and f.risk_score >= 80 for f in tls)


def test_write_demo_pcap_and_cli(tmp_path, capsys):
    target = tmp_path / "demo.pcap"
    info = demo_pcap.write_demo_pcap(target, base_time=BASE)
    assert target.exists()
    assert info["path"] == str(target)
    assert info["packets"] == 150
    assert info["size_bytes"] == target.stat().st_size
    data = target.read_bytes()
    assert info["sha256"] == hashes(data)["sha256"] and len(info["sha256"]) == 64
    assert info["start_time"] and info["end_time"]
    assert read_pcap_bytes(data) and len(read_pcap_bytes(data)) == 150
    # the file is a valid, replayable demonstration capture
    assert len(analyze_capture_bytes(data).flows) == 16

    out = tmp_path / "cli" / "cli_demo.pcap"
    rc = demo_pcap.main(["--output", str(out)])
    assert rc == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["packets"] == 150
    assert out.exists() and out.stat().st_size == printed["size_bytes"]
