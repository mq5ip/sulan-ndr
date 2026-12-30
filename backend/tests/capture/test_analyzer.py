"""Flow analyzer tests: reassembly, protocol recognition, risk flags, carving and slicing."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone

import pytest

from app.domains.capture import generate_demo_packets, storage
from app.domains.capture.analyzer import (
    FlowAnalyzer,
    analyze_raw_packets,
    classify_direction,
    dns_threat_flags,
    extract_flow_packets,
    flow_key_for_packet,
    make_flow_key,
)
from app.domains.capture.demo_pcap import ACK, FIN, PSH, SYN, TcpConversation, _TrafficBuilder, _eth, _ipv4, _mac_for, _tcp_segment
from app.domains.capture.http_parser import build_http_request, build_http_response
from app.domains.capture.packet import RawPacket, parse_frame
from app.domains.capture.pcap_io import build_pcap_bytes
from app.domains.capture.protocols import build_modbus_request, build_modbus_response

BASE = datetime(2025, 3, 1, 10, 0, 0, tzinfo=timezone.utc)
CI, SI = "10.20.0.1", "10.20.0.2"


@pytest.fixture(scope="module")
def demo_result():
    packets = generate_demo_packets(base_time=BASE)
    return packets, analyze_raw_packets(packets)


def _flow(result, *, app=None, port=None, sni=None):
    for f in result.flows:
        if app is not None and f.app_protocol != app:
            continue
        if port is not None and f.dst_port != port and f.src_port != port:
            continue
        if sni is not None and (f.tls is None or f.tls.sni != sni):
            continue
        return f
    raise AssertionError(f"flow not found: app={app} port={port} sni={sni}")


# ---------------------------------------------------------------------------
# helpers / pure functions
# ---------------------------------------------------------------------------
def test_make_flow_key_and_direction_helpers():
    assert make_flow_key("TCP", "10.0.0.2", 5, "10.0.0.1", 6) == "TCP:10.0.0.1:6-10.0.0.2:5"
    assert make_flow_key("UDP", "10.0.0.2", 53, "10.0.0.1", 5353) == "UDP:10.0.0.1:5353-10.0.0.2:53"
    assert make_flow_key("ICMP", "10.0.0.2", 0, "10.0.0.1", 0) == "ICMP:10.0.0.1-10.0.0.2"
    assert classify_direction("10.0.0.1", "192.168.1.1") == "internal"
    assert classify_direction("10.0.0.1", "8.8.8.8") == "outbound"
    assert classify_direction("8.8.8.8", "10.0.0.1") == "inbound"
    assert classify_direction("8.8.8.8", "1.1.1.1") == "external"
    assert classify_direction("10.0.0.1", None) == "unknown"


def test_dns_threat_flags_heuristics():
    assert dns_threat_flags("www.example.com", "A", "NOERROR") == []
    flags = dns_threat_flags("a7f3k9x2q1m8z4v6b0n5c3d7w2e9r1t8y4u6i0o.data-exfil.top", "TXT", "NOERROR")
    for f in ("long_query_name", "txt_query", "suspicious_tld", "high_entropy_subdomain", "dga_like"):
        assert f in flags
    assert "nxdomain" in dns_threat_flags("nope.example.com", "A", "NXDOMAIN")
    assert "nxdomain" in dns_threat_flags("nope.example.com", "A", 3)
    assert "unusual_query_type" in dns_threat_flags("a.example.com", "ANY", "NOERROR")
    assert dns_threat_flags("a.example.com", "A", "NXDOMAIN") == ["nxdomain"]


# ---------------------------------------------------------------------------
# demo capture analysis (all protocols, all payload-only on non-standard ports)
# ---------------------------------------------------------------------------
def test_demo_flow_inventory(demo_result):
    packets, result = demo_result
    assert len(packets) == 150
    assert result.packets_total == 150
    assert result.bytes_total == sum(len(p.data) for p in packets)
    assert len(result.flows) == 16
    counts = Counter(f.app_protocol for f in result.flows)
    assert counts == {
        "ICMP": 1, "DNS": 3, "HTTP": 3, "SMTP": 1, "FTP": 1, "FTP-DATA": 1,
        "SMB": 1, "Modbus": 1, "MQTT": 1, "TLS": 2, "SSH": 1,
    }
    assert sum(f.packets_total for f in result.flows) == 150
    assert sum(f.packets_fwd + f.packets_rev for f in result.flows) == 150
    for f in result.flows:
        assert f.app_protocol != "Unknown", f"unclassified flow {f.flow_key}"
        assert f.packets_total == f.packets_fwd + f.packets_rev
        assert f.bytes_total == f.bytes_fwd + f.bytes_rev
        assert f.start_time <= f.end_time
        assert f.duration_ms == pytest.approx((f.end_time - f.start_time).total_seconds() * 1000, abs=1)
        assert f.protocol in ("TCP", "UDP", "ICMP")
        assert f.flow_key.startswith(f.protocol + ":")
    # non-standard ports prove there is no port -> protocol mapping
    assert _flow(result, app="HTTP").dst_port == 8080
    assert _flow(result, app="DNS").dst_port == 5300
    assert _flow(result, app="SMTP").dst_port == 2525
    assert _flow(result, app="FTP").dst_port == 2121
    assert _flow(result, app="SMB").dst_port == 1445
    assert _flow(result, app="Modbus").dst_port == 1502
    assert _flow(result, app="MQTT").dst_port == 1884
    assert _flow(result, app="SSH").dst_port == 2222
    assert all(f.dst_port == 8443 for f in result.flows if f.app_protocol == "TLS")


def test_http_download_and_carving(demo_result):
    _, result = demo_result
    flows = sorted([f for f in result.flows if f.app_protocol == "HTTP"], key=lambda f: f.start_time)
    download, upload, sqli = flows
    assert download.http["method"] == "GET"
    assert download.http["uri"] == "/download/report.pdf"
    assert download.http["host"] == "portal.example.com"
    assert download.http["status_code"] == 200
    assert download.http["response_content_type"] == "application/pdf"
    assert download.risk_score == 0
    assert len(download.files) == 1
    pdf = download.files[0]
    assert pdf.filename == "quarterly-report.pdf"
    assert pdf.source_protocol == "HTTP" and pdf.direction == "download"
    assert pdf.mime_type == "application/pdf" and pdf.extension == "pdf"
    assert pdf.data.startswith(b"%PDF-1.4")
    assert pdf.size_bytes == len(pdf.data) == 319
    assert pdf.av_verdict == "unknown"
    assert len(pdf.sha256) == 64 and len(pdf.md5) == 32 and len(pdf.sha1) == 40

    assert upload.http["method"] == "POST" and upload.http["uri"] == "/upload/avatar"
    assert len(upload.files) == 1
    evil = upload.files[0]
    assert evil.filename == "evil.exe" and evil.direction == "upload"
    assert evil.file_type == "exe" or evil.extension == "exe"
    assert evil.av_verdict == "suspicious" and evil.av_signature
    assert "executable_transfer" in upload.meta["attack_flags"]
    assert "suspicious_file" in upload.meta["attack_flags"]
    assert upload.risk_score >= 30

    assert sqli.http["method"] == "POST" and sqli.http["uri"] == "/login"
    assert "sqli" in sqli.meta["attack_flags"]
    assert "scanner_user_agent" in sqli.meta["attack_flags"]
    assert sqli.files == []
    assert sqli.risk_score >= 45
    assert sqli.meta["risk_flags"]


def test_dns_records_and_flags(demo_result):
    _, result = demo_result
    dns_flows = [f for f in result.flows if f.app_protocol == "DNS"]
    assert len(dns_flows) == 3
    records = [r for f in dns_flows for r in f.dns]
    assert len(records) == 3
    by_name = {r.query_name: r for r in records}
    good = by_name["www.example.com"]
    assert good.query_type == "A" and good.response_code == "NOERROR"
    assert good.threat_flags == [] and good.answers
    assert good.src_port > 50000 and good.dst_port == 5300 and good.dst_ip == "10.10.2.53"
    assert [a.get("type") for a in good.answers] == ["A"]
    assert any("93.184.216.34" in str(a.get("data")) for a in good.answers)

    bad = by_name["a7f3k9x2q1m8z4v6b0n5c3d7w2e9r1t8y4u6i0o.data-exfil.top"]
    assert bad.query_type == "TXT"
    for flag in ("long_query_name", "txt_query", "suspicious_tld", "high_entropy_subdomain", "dga_like"):
        assert flag in bad.threat_flags
    nx = by_name["nope.missing-domain.example.com"]
    assert nx.response_code == "NXDOMAIN" and nx.threat_flags == ["nxdomain"] and nx.answers == []
    risk_by_name = {r.query_name: f.risk_score for f in dns_flows for r in f.dns}
    assert risk_by_name["www.example.com"] == 0
    assert risk_by_name["a7f3k9x2q1m8z4v6b0n5c3d7w2e9r1t8y4u6i0o.data-exfil.top"] >= 60
    assert risk_by_name["nope.missing-domain.example.com"] >= 15


def test_tls_legit_and_suspicious(demo_result):
    _, result = demo_result
    tls_flows = [f for f in result.flows if f.app_protocol == "TLS"]
    assert len(tls_flows) == 2
    legit = _flow(result, app="TLS", sni="api.example.com")
    t = legit.tls
    assert t.tls_version == "TLS1.2" and "AES_128_GCM" in t.cipher_suite
    assert t.risk_flags == [] and legit.risk_score == 0
    assert t.cert_is_self_signed is False and t.cert_is_expired is False
    assert "Example Root CA" in (t.cert_issuer or "")
    assert len(t.cert_sha256) == 64
    assert t.alpn == ["h2"]
    assert t.ja3 and t.ja4 and t.ja3s and t.ja4s
    assert t.ja4.startswith("t13d")
    assert legit.direction == "internal"
    assert legit.meta["tls"]["sni"] == "api.example.com"
    stats = t.packet_length_stats
    assert stats["client"]["count"] > 0 and stats["server"]["count"] > 0
    assert "up_down_packets_ratio" in stats and "up_down_bytes_ratio" in stats
    assert stats["up_down_bytes_ratio"] < 1.0  # server sends more bytes (download heavy)
    timing = t.timing_stats
    assert timing["duration_ms"] > 0 and timing["handshake_ms"] >= 0
    assert "inter_arrival_mean_ms" in timing["client"]
    assert t.client_bytes == stats["client"]["bytes"] and t.server_bytes == stats["server"]["bytes"]

    bad = _flow(result, app="TLS", sni="update-login.top")
    tb = bad.tls
    assert tb.tls_version == "TLS1.0"
    assert tb.cert_is_self_signed is True and tb.cert_is_expired is True
    assert "3DES" in tb.cipher_suite
    for flag in ("weak_protocol", "weak_cipher", "self_signed_cert", "expired_cert", "suspicious_sni_tld"):
        assert flag in tb.risk_flags
        assert flag in bad.meta["risk_flags"]
    assert bad.risk_score == 80
    assert bad.direction == "outbound"
    assert bad.dst_ip == "45.83.220.66"
    assert tb.ja4.startswith("t10d")


def test_smtp_attachments_and_metadata(demo_result):
    _, result = demo_result
    smtp = _flow(result, app="SMTP")
    meta = smtp.meta["smtp"]
    assert meta["subject"] == "Invoice and shipping update"
    assert meta["helo"] == "workstation-21.example.com"
    assert meta["mail_from"] == "alice@example.com" and meta["rcpt_to"] == ["bob@example.com"]
    assert meta["attachment_count"] == 2
    assert all("data" not in a for a in meta["attachments"])  # bytes never stored in metadata
    names = {f.filename: f for f in smtp.files}
    assert set(names) == {"invoice.pdf", "shipping_update.exe"}
    assert names["invoice.pdf"].source_protocol == "SMTP" and names["invoice.pdf"].direction == "attachment"
    assert names["invoice.pdf"].data.startswith(b"%PDF")
    assert names["shipping_update.exe"].av_verdict == "suspicious"
    assert names["shipping_update.exe"].extension == "exe"
    assert "executable_attachment" in smtp.meta["attack_flags"]
    assert any("executable_attachment" in fl for fl in (smtp.meta.get("risk_flags") or []))
    assert smtp.risk_score >= 30


def test_ftp_control_and_data_carving(demo_result):
    _, result = demo_result
    ftp = _flow(result, app="FTP")
    data = _flow(result, app="FTP-DATA")
    info = ftp.meta["ftp"]
    assert info["username"] == "analyst" and info["password_present"] is True
    assert info["data_port"] == 49940 and info["auth_success"] is True
    assert any(f["filename"] == "report.zip" and f["direction"] == "download" for f in info["files"])
    assert "cleartext_credentials" in info["risk_flags"]
    assert "cleartext_credentials" in ftp.meta["risk_flags"]
    assert ftp.risk_score >= 20
    assert len(ftp.files) == 1
    zf = ftp.files[0]
    assert zf.filename == "report.zip" and zf.source_protocol == "FTP" and zf.direction == "download"
    assert zf.data.startswith(b"PK\x03\x04") and zf.mime_type == "application/zip"
    assert data.dst_port == 49940
    assert data.meta["ftp_data"]["control_flow_key"] == ftp.flow_key
    assert data.meta["ftp_data"]["files"] == ["report.zip"]
    assert "report.zip" in info["recovered_files"]
    # control flow itself does not carry the data stream bytes
    assert ftp.bytes_total < data.bytes_total + 1500


def test_smb_modbus_mqtt_ssh_icmp(demo_result):
    _, result = demo_result
    smb = _flow(result, app="SMB")
    assert smb.dst_port == 1445
    assert [c["command"] for c in smb.meta["smb"]["commands"]] == ["NEGOTIATE", "NEGOTIATE"]
    assert smb.meta["smb"]["dialects"] == ["3.1.1"]

    modbus = _flow(result, app="Modbus")
    mm = modbus.meta["modbus"]
    assert "Read Holding Registers" in mm["functions"] and "Write Single Register" in mm["functions"]
    assert mm["write_operations"] >= 1 and mm["exception_responses"] >= 1
    assert mm["requests"] and mm["responses"]
    assert any(r.get("request") is False for r in mm["responses"] if r.get("function_code") == 3)
    assert any(r.get("is_exception") for r in mm["responses"])
    assert "ics_write_operation" in modbus.meta["ics_flags"]
    assert "ics_exception_response" in modbus.meta["ics_flags"]
    assert modbus.risk_score >= 60

    mqtt = _flow(result, app="MQTT")
    mq = mqtt.meta["mqtt"]
    assert mq["connect"]["client_id"] == "hmi-01" and mq["connect"]["username"] == "factory"
    assert mq["connect"]["has_password"] is True and "password" not in mq["connect"]
    assert set(mq["subscribed_topics"]) == {"factory/line1/telemetry", "device/cmd/reboot"}
    assert "factory/line1/telemetry" in [p["topic"] for p in mq["publishes"]]
    assert "suspicious_mqtt_topic" in mqtt.meta["ics_flags"]
    assert mqtt.risk_score >= 15

    ssh = _flow(result, app="SSH")
    assert "OpenSSH_9.3" in ssh.meta["ssh"]["client_banner"]
    assert "OpenSSH_8.9" in ssh.meta["ssh"]["server_banner"]

    icmp = _flow(result, app="ICMP")
    assert icmp.protocol == "ICMP" and icmp.meta["icmp"]["echo_request"] and icmp.meta["icmp"]["echo_reply"]
    assert icmp.src_port == 0 and icmp.dst_port == 0


# ---------------------------------------------------------------------------
# reassembly & port independence
# ---------------------------------------------------------------------------
def _manual_convo_frames(client_port, server_port, request, response, *, out_of_order=False):
    pkts: list[RawPacket] = []
    t = BASE
    cmac, smac = _mac_for(CI), _mac_for(SI)

    def add(from_client, flags, seq, ack, payload):
        nonlocal t
        t = t + timedelta(seconds=0.01)
        if from_client:
            seg = _tcp_segment(CI, SI, client_port, server_port, seq, ack, flags, payload)
            frame = _eth(smac, cmac, _ipv4(CI, SI, 6, seg))
        else:
            seg = _tcp_segment(SI, CI, server_port, client_port, seq, ack, flags, payload)
            frame = _eth(cmac, smac, _ipv4(SI, CI, 6, seg))
        pkts.append(RawPacket(ts=t, data=frame, link_type=1))

    cseq, sseq = 1000, 5000
    add(True, SYN, cseq, 0, b"")
    add(False, SYN | ACK, sseq, cseq + 1, b"")
    cseq += 1
    sseq += 1
    add(True, ACK, cseq, sseq, b"")
    part1, part2 = request[: len(request) // 2], request[len(request) // 2 :]
    if out_of_order:
        add(True, PSH | ACK, cseq + len(part1), sseq, part2)
        add(True, PSH | ACK, cseq, sseq, part1)
    else:
        add(True, PSH | ACK, cseq, sseq, part1)
        add(True, PSH | ACK, cseq + len(part1), sseq, part2)
    cseq += len(request)
    add(False, PSH | ACK, sseq, cseq, response)
    sseq += len(response)
    add(True, FIN | ACK, cseq, sseq, b"")
    add(False, FIN | ACK, sseq, cseq + 1, b"")
    add(True, ACK, cseq + 1, sseq + 1, b"")
    return pkts


@pytest.mark.parametrize("client_port,server_port,out_of_order", [(44444, 4444, False), (33333, 9999, True)])
def test_port_independent_http_and_reassembly(client_port, server_port, out_of_order):
    req = build_http_request("GET", "/port-independent", host="weird.example", headers={"User-Agent": "pytest"})
    resp = build_http_response(status=200, headers={"Content-Type": "text/html"}, body=b"<html>ok</html>")
    pkts = _manual_convo_frames(client_port, server_port, req, resp, out_of_order=out_of_order)
    result = analyze_raw_packets(pkts)
    assert len(result.flows) == 1
    f = result.flows[0]
    assert f.app_protocol == "HTTP"
    assert f.http["method"] == "GET" and f.http["uri"] == "/port-independent"
    assert f.http["host"] == "weird.example" and f.http["status_code"] == 200
    assert f.tcp_state == "closed"
    assert (f.packets_fwd, f.packets_rev) == (6, 3)
    assert f.bytes_total == sum(len(p.data) for p in pkts)


def test_port_independent_modbus_on_arbitrary_port():
    b = _TrafficBuilder(BASE)
    convo = TcpConversation(b, CI, 45555, SI, 8888)
    convo.handshake()
    req = build_modbus_request(21, 1, 6, b"\x00\x64\x00\x01")
    resp = build_modbus_response(21, 1, 6, b"\x00\x64\x00\x01")
    convo.client_send(req)
    convo.server_send(resp)
    convo.close()
    result = analyze_raw_packets(b.packets)
    assert len(result.flows) == 1
    f = result.flows[0]
    assert f.app_protocol == "Modbus", f.meta
    assert f.meta["modbus"]["write_operations"] >= 1
    assert f.dst_port == 8888


def test_stream_limit_and_single_flow_per_5tuple():
    req = build_http_request("GET", "/a", host="h")
    resp = build_http_response(status=200, headers={"Content-Type": "text/html"}, body=b"ok")
    pkts = _manual_convo_frames(40001, 40002, req, resp)
    # two flows distinguished only by client port stay separate
    pkts2 = _manual_convo_frames(40003, 40002, req, resp)
    result = analyze_raw_packets(pkts + pkts2)
    assert len(result.flows) == 2
    assert len({f.flow_key for f in result.flows}) == 2


def test_flow_key_for_packet_matches_analyzer_keys(demo_result):
    packets, result = demo_result
    keys = {f.flow_key for f in result.flows}
    for raw in packets:
        pkt = parse_frame(raw.data, raw.ts)
        assert flow_key_for_packet(pkt) in keys
    icmp_key = "ICMP:10.10.1.21-10.10.2.10"
    assert icmp_key in keys


# ---------------------------------------------------------------------------
# slicing / extraction
# ---------------------------------------------------------------------------
def test_extract_and_slice_flow(demo_result):
    packets, result = demo_result
    http = _flow(result, app="HTTP", port=8080)
    sliced = extract_flow_packets(packets, http.flow_key)
    assert len(sliced) == http.packets_total
    assert all(flow_key_for_packet(parse_frame(p.data, p.ts)) == http.flow_key for p in sliced)
    limited = extract_flow_packets(packets, http.flow_key, limit=3)
    assert len(limited) == 3
    assert extract_flow_packets(packets, "TCP:1.1.1.1:1-2.2.2.2:2") == []

    # slice round-trips through pcap writer and re-analyzes to the same single flow
    slice_packets = storage.slice_by_flow(packets, http.flow_key)
    data = storage.build_slice_bytes(slice_packets)
    from app.domains.capture.pcap_io import read_pcap_bytes

    reparsed = analyze_raw_packets(read_pcap_bytes(data))
    assert len(reparsed.flows) == 1
    assert reparsed.flows[0].flow_key == http.flow_key
    assert reparsed.flows[0].app_protocol == "HTTP"
    assert len(reparsed.flows[0].files) == 1 and reparsed.flows[0].files[0].filename == "quarterly-report.pdf"

    # filter slicing
    udp_only = storage.slice_by_filter(packets, lambda pkt: pkt.protocol == "UDP")
    assert len(udp_only) == 6  # 3 DNS query/response pairs
    # alert-style slicing by flow key
    alert_slice = storage.slice_by_alert(packets, flow_key=http.flow_key, window_seconds=120.0)
    assert len(alert_slice) == http.packets_total
    # alert-style slicing by 5-tuple + time window
    smtp = _flow(result, app="SMTP")
    by_tuple = storage.slice_by_alert(
        packets, src_ip=smtp.src_ip, dst_ip=smtp.dst_ip, src_port=smtp.src_port, dst_port=smtp.dst_port,
        start_time=smtp.start_time - timedelta(seconds=1), end_time=smtp.end_time + timedelta(seconds=1),
    )
    assert len(by_tuple) == smtp.packets_total
    none_slice = storage.slice_by_alert(packets, flow_key="TCP:9.9.9.9:1-8.8.8.8:2")
    assert none_slice == []


def test_build_pcap_bytes_from_slice_preserves_timestamps(demo_result):
    packets, result = demo_result
    dns = _flow(result, app="DNS")
    sliced = storage.slice_by_flow(packets, dns.flow_key)
    from app.domains.capture.pcap_io import read_pcap_bytes

    reparsed = read_pcap_bytes(storage.build_slice_bytes(sliced))
    assert [p.ts for p in reparsed] == [p.ts for p in sliced]
    assert [p.data for p in reparsed] == [p.data for p in sliced]

def test_flow_result_carries_ethernet_src_dst_mac(demo_result):
    """Ethernet captures record the forward-direction src/dst MAC on each flow."""
    _packets, result = demo_result
    flows = {f.flow_key: f for f in result.flows}
    sample = next(f for f in flows.values() if f.app_protocol == "HTTP")
    assert sample.src_mac and sample.dst_mac
    assert len(sample.src_mac.split(":")) == 6 and len(sample.dst_mac.split(":")) == 6
    assert sample.src_mac != sample.dst_mac
    # every demo flow comes from an Ethernet frame so all carry MACs
    assert all(f.src_mac and f.dst_mac for f in result.flows)


def test_non_ethernet_link_type_leaves_mac_null():
    """Raw-IP link types have no L2 header, so MAC fields stay None."""
    import struct
    from datetime import datetime, timezone

    from app.domains.capture.analyzer import FlowAnalyzer
    from app.domains.capture.packet import parse_frame

    src_ip = bytes([10, 10, 0, 1])
    dst_ip = bytes([10, 10, 0, 2])
    tcp = struct.pack("!HHIIHHHH", 40000, 80, 1, 0, (5 << 12) | 0x02, 65535, 0, 0)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0x4000, 64, 6, 0, src_ip, dst_ip) + tcp
    pkt = parse_frame(ip, datetime(2025, 1, 1, tzinfo=timezone.utc), link_type=101)
    assert pkt.src_mac is None and pkt.dst_mac is None
    an = FlowAnalyzer()
    an.feed(pkt)
    flow = an.finish().flows[0]
    assert flow.src_mac is None and flow.dst_mac is None

