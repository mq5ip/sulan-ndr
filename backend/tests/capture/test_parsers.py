"""Unit tests for the L2-L7 parser stack, TLS fingerprinting, protocols and file carving."""
from __future__ import annotations

import socket
import struct
from datetime import datetime, timedelta, timezone

import pytest

from app.domains.capture import bpf, dns_parser, file_carver, http_parser, packet, protocols, tls_fingerprint
from app.domains.capture.demo_pcap import _eth, _icmp_frame, _ipv4, _mac_for, _tcp_segment, _udp_frame

TS = datetime(2025, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
SRC = "10.10.1.21"
DST = "10.10.2.10"


def _tcp_frame(src=SRC, dst=DST, sport=12345, dport=8080, seq=1, ack=0, flags=0x18, payload=b""):
    return _eth(_mac_for(dst), _mac_for(src), _ipv4(src, dst, 6, _tcp_segment(src, dst, sport, dport, seq, ack, flags, payload)))


def _pkt(frame):
    return packet.parse_frame(frame, TS)


# ---------------------------------------------------------------------------
# packet parsing
# ---------------------------------------------------------------------------
def test_parse_ethernet_ipv4_tcp():
    frame = _tcp_frame(sport=50000, dport=8080, seq=100, ack=200, flags=0x18, payload=b"hello")
    p = _pkt(frame)
    assert p.ip_version == 4
    assert p.protocol == "TCP"
    assert (p.src_ip, p.dst_ip, p.src_port, p.dst_port) == (SRC, DST, 50000, 8080)
    assert p.payload == b"hello"
    assert p.tcp_payload == b"hello"
    assert p.is_tcp and not p.is_udp
    assert p.tcp_seq == 100 and p.tcp_ack == 200
    assert p.src_mac == "02:00:00:00:01:15" and p.dst_mac == "02:00:00:00:02:0a"
    assert p.ttl == 64 and p.raw_len == len(frame)
    assert p.endpoints() == (SRC, 50000, DST, 8080)


def test_parse_syn_ack_fin_flags():
    syn = _pkt(_tcp_frame(flags=0x02))
    assert syn.tcp_syn and not syn.tcp_ack_flag
    synack = _pkt(_tcp_frame(flags=0x12))
    assert synack.tcp_syn and synack.tcp_ack_flag
    fin = _pkt(_tcp_frame(flags=0x01))
    assert fin.tcp_fin
    rst = _pkt(_tcp_frame(flags=0x04))
    assert rst.tcp_rst


def test_parse_udp_and_icmp():
    udp = _pkt(_udp_frame(SRC, DST, 5300, 5300, b"dns-bytes"))
    assert udp.protocol == "UDP" and udp.is_udp
    assert (udp.src_port, udp.dst_port) == (5300, 5300)
    assert udp.payload == b"dns-bytes"
    icmp = _pkt(_icmp_frame(SRC, "10.10.1.50", 8, 7, 1, b"ping"))
    assert icmp.protocol == "ICMP" and icmp.is_icmp
    assert icmp.icmp_type == 8 and icmp.icmp_code == 0
    assert icmp.payload.endswith(b"ping")


def test_parse_vlan():
    inner = _ipv4(SRC, DST, 6, _tcp_segment(SRC, DST, 40000, 443, 1, 0, 0x02, b""))
    frame = _eth(_mac_for(DST), _mac_for(SRC), struct.pack("!HH", 100, 0x0800) + inner, ethertype=0x8100)
    p = _pkt(frame)
    assert p.vlan == 100
    assert p.protocol == "TCP" and p.dst_port == 443


def test_parse_ipv6_udp():
    src = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    dst = socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    udp = struct.pack("!HHHH", 5353, 5353, 8 + 4, 0) + b"abcd"
    ip6 = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst
    frame = _eth(_mac_for(DST), _mac_for(SRC), ip6 + udp, ethertype=0x86DD)
    p = _pkt(frame)
    assert p.ip_version == 6
    assert p.protocol == "UDP"
    assert p.src_ip == "2001:db8::1" and p.dst_ip == "2001:db8::2"
    assert p.src_port == 5353 and p.payload == b"abcd"


def test_parse_arp():
    arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, b"\x02" * 6, socket.inet_aton(SRC), b"\x00" * 6, socket.inet_aton(DST))
    frame = _eth(b"\xff" * 6, _mac_for(SRC), arp, ethertype=0x0806)
    p = _pkt(frame)
    assert p.protocol == "ARP"
    assert p.is_tcp is False and p.is_udp is False


def test_parse_frame_never_raises_on_garbage():
    for blob in (b"", b"\x00", b"\x01\x02\x03", b"\xff" * 13, b"\x00" * 12 + b"\x08\x00" + b"\x45"):
        p = packet.parse_frame(blob, TS)
        assert isinstance(p, packet.Packet)
        assert p.ts == TS


def test_parse_raw_packet_uses_raw_length():
    frame = _tcp_frame(payload=b"abc")
    raw = packet.RawPacket(ts=TS, data=frame, link_type=1, orig_len=len(frame) + 100)
    p = packet.parse_raw_packet(raw)
    assert p.raw_len == len(frame) + 100
    assert p.protocol == "TCP"


def test_snaplen_truncated_payload():
    frame = _tcp_frame(payload=b"0123456789")
    p = packet.parse_frame(frame[:14 + 20 + 20 + 4], TS, raw_len=len(frame))
    assert p.protocol == "TCP"
    assert p.raw_len == len(frame)


# ---------------------------------------------------------------------------
# BPF subset
# ---------------------------------------------------------------------------
def test_bpf_filters():
    tcp = _pkt(_tcp_frame(dport=8080))
    udp = _pkt(_udp_frame(SRC, DST, 5300, 5300, b"x"))
    icmp = _pkt(_icmp_frame(SRC, "10.10.1.50", 8, 1, 1, b"p"))
    assert bpf.compile_bpf(None)(tcp) and bpf.compile_bpf("")(udp)
    assert bpf.match_bpf("tcp port 8080", tcp)
    assert not bpf.match_bpf("tcp port 8080", udp)
    assert bpf.match_bpf("udp port 5300", udp)
    assert bpf.match_bpf("port 5300", udp)
    assert bpf.match_bpf("port 8080", tcp)
    assert bpf.match_bpf("host 10.10.1.21", tcp) and bpf.match_bpf("host 10.10.1.21", udp)
    assert bpf.match_bpf("src host 10.10.1.21", tcp)
    assert not bpf.match_bpf("src host 10.10.2.10", tcp)
    assert bpf.match_bpf("dst host 10.10.2.10", tcp)
    assert bpf.match_bpf("net 10.10.0.0/16", tcp)
    assert not bpf.match_bpf("net 192.168.0.0/16", tcp)
    assert bpf.match_bpf("tcp and port 8080", tcp)
    assert bpf.match_bpf("tcp and port 8080", tcp)
    assert bpf.match_bpf("not tcp", udp)
    assert bpf.match_bpf("icmp", icmp) and not bpf.match_bpf("icmp", tcp)
    assert bpf.match_bpf("tcp or icmp", icmp)
    assert bpf.match_bpf("(tcp or udp) and dst port 8080", tcp)
    assert bpf.match_bpf("portrange 8000-9000", tcp)
    assert bpf.match_bpf("dst portrange 5000-6000", udp)
    assert not bpf.match_bpf("ip", _pkt(_eth(_mac_for(DST), _mac_for(SRC), b"\x00" * 28, ethertype=0x0806)))


@pytest.mark.parametrize("expr", ["banana", "tcp port", "port notaport", "src or dst host 1.1.1.1", "portrange 9000-8000"])
def test_bpf_invalid_expressions(expr):
    with pytest.raises(bpf.BPFError):
        bpf.compile_bpf(expr)


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------
def test_dns_query_roundtrip():
    raw = dns_parser.build_dns_query("www.example.com", "A", txid=0x4242)
    assert dns_parser.looks_like_dns(raw)
    msg = dns_parser.parse_dns_message(raw)
    assert msg.transaction_id == 0x4242 and not msg.is_response
    assert msg.qname == "www.example.com" and msg.qtype == "A"
    assert msg.questions[0].qclass == "IN"


def test_dns_response_a_aaaa_txt_mx():
    raw = dns_parser.build_dns_response(
        "www.example.com", "A", txid=0x4242,
        answers=[("www.example.com", "A", 300, "93.184.216.34"), ("www.example.com", "AAAA", 300, "2606:2800:220:1::1")],
    )
    msg = dns_parser.parse_dns_message(raw)
    assert msg.is_response and msg.rcode == "NOERROR"
    assert len(msg.answers) == 2
    by_type = {a.rtype: a.as_dict() for a in msg.answers}
    assert by_type["A"]["ttl"] == 300 and "93.184.216.34" in str(by_type["A"]["data"])
    assert "2606:2800:220:1::1" in str(by_type["AAAA"]["data"])

    txt_raw = dns_parser.build_dns_response("a.top", "TXT", txid=1, answers=[("a.top", "TXT", 60, "v=spf1 ~all")])
    txt = dns_parser.parse_dns_message(txt_raw)
    assert txt.qtype == "TXT"
    assert "v=spf1" in str(txt.answers[0].as_dict()["data"])

    mx_raw = dns_parser.build_dns_response("example.com", "MX", txid=2, answers=[("example.com", "MX", 60, "10 mail.example.com")])
    mx = dns_parser.parse_dns_message(mx_raw)
    assert "mail.example.com" in str(mx.answers[0].as_dict()["data"])


def test_dns_nxdomain_and_compression():
    raw = dns_parser.build_dns_response("nope.missing-domain.example.com", "A", txid=7, rcode=3, answers=[])
    msg = dns_parser.parse_dns_message(raw)
    assert msg.rcode == "NXDOMAIN" and msg.answers == []
    # compression pointers: two questions sharing the suffix
    q1 = dns_parser.build_dns_query("host1.example.com", "A", txid=9)
    assert len(q1) < 40
    assert q1[2] & 0x01  # RD flag (high byte of the DNS flags word)


def test_dns_nul_and_control_bytes_are_sanitized():
    """Malformed DNS labels can carry NUL/control octets; PostgreSQL text
    columns reject NUL, so the parser must escape them instead of failing the
    whole flow batch."""
    assert dns_parser.sanitize_dns_name("a\x00b") == "a\\x00b"
    assert dns_parser.sanitize_dns_name(None) == ""
    cleaned = dns_parser.sanitize_dns_name("bad\x00\x01name")
    assert "\x00" not in cleaned and "\x01" not in cleaned
    # hand-craft a DNS query whose label contains a NUL byte
    bad = bytearray(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00")
    bad += bytes([3]) + b"a\x00b" + b"\x00"
    bad += b"\x00\x01\x00\x01"
    msg = dns_parser.parse_dns_message(bytes(bad))
    assert msg.questions and "\x00" not in msg.questions[0].name
    assert msg.questions[0].name == "a\\x00b"


def test_dns_looks_like_and_errors():
    assert not dns_parser.looks_like_dns(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert not dns_parser.looks_like_dns(b"\x00" * 20)
    assert not dns_parser.looks_like_dns(b"\x01\x02")
    with pytest.raises(dns_parser.DnsParseError):
        dns_parser.parse_dns_message(b"\x00" * 5)
    bad = bytearray(dns_parser.build_dns_query("www.example.com", "A"))
    bad[5] = 25  # absurd question count
    with pytest.raises(dns_parser.DnsParseError):
        dns_parser.parse_dns_message(bytes(bad))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def test_http_request_response_roundtrip():
    req = http_parser.build_http_request("GET", "/a?x=1", host="h.test", headers={"User-Agent": "pytest/1.0"})
    assert http_parser.looks_like_http_request(req)
    msgs = http_parser.parse_http_messages(req)
    assert len(msgs) == 1 and msgs[0].is_request
    assert msgs[0].method == "GET" and msgs[0].uri == "/a?x=1"
    assert msgs[0].header("host") == "h.test" and msgs[0].header("user-agent") == "pytest/1.0"

    body = b"%PDF-1.4\nhello pdf"
    resp = http_parser.build_http_response(status=200, headers={"Content-Type": "application/pdf", "Content-Disposition": 'attachment; filename="r.pdf"'}, body=body)
    assert http_parser.looks_like_http_response(resp)
    rmsgs = http_parser.parse_http_messages(resp)
    assert len(rmsgs) == 1 and not rmsgs[0].is_request
    assert rmsgs[0].status_code == 200 and rmsgs[0].body == body
    assert rmsgs[0].header("content-type") == "application/pdf"


def test_http_chunked_body():
    raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
    msgs = http_parser.parse_http_messages(raw)
    assert len(msgs) == 1
    assert msgs[0].body == b"hello world"


def test_http_post_content_length():
    body = b"username=admin' OR '1'='1&password=x"
    req = http_parser.build_http_request("POST", "/login", host="portal.example.com", headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    msg = http_parser.parse_http_messages(req)[0]
    assert msg.method == "POST" and msg.body == body
    assert msg.header("content-type") == "application/x-www-form-urlencoded"


def test_http_multipart_roundtrip():
    payload = b"MZ\x90\x00" + b"A" * 100
    ctype, body = http_parser.build_multipart(
        fields=[("title", "upload")],
        files=[("file", "evil.exe", "application/octet-stream", payload)],
        boundary="----pytestboundary",
    )
    assert "multipart/form-data" in ctype and "pytestboundary" in ctype
    parts = http_parser.parse_multipart(body, ctype)
    names = {p.name: p for p in parts}
    assert names["title"].data.strip() == b"upload"
    assert names["file"].filename == "evil.exe"
    assert names["file"].content_type == "application/octet-stream"
    assert names["file"].data == payload

    req = http_parser.build_http_request("POST", "/upload", host="files.example.com", headers={"Content-Type": ctype}, body=body)
    msg = http_parser.parse_http_messages(req)[0]
    assert msg.header("content-type") == ctype
    parts2 = http_parser.parse_multipart(msg.body, msg.header("content-type"))
    assert any(p.filename == "evil.exe" and p.data == payload for p in parts2)


def test_filename_from_disposition():
    assert http_parser.filename_from_disposition('attachment; filename="quarterly report.pdf"') == "quarterly report.pdf"
    assert http_parser.filename_from_disposition("attachment; filename=report.zip") == "report.zip"
    quoted = http_parser.filename_from_disposition("attachment; filename*=UTF-8''%E6%8A%A5%E5%91%8A.pdf")
    assert quoted is not None and "报告.pdf" in quoted
    assert http_parser.filename_from_disposition("inline") in (None, "")


# ---------------------------------------------------------------------------
# TLS
# ---------------------------------------------------------------------------
def test_tls_client_hello_ja3_ja4():
    hs = tls_fingerprint.build_client_hello_handshake(sni="api.example.com", alpn=["h2", "http/1.1"], random=b"\x11" * 32)
    record = tls_fingerprint.encode_handshake(hs)
    assert tls_fingerprint.looks_like_tls(record)
    ch = tls_fingerprint.parse_client_hello(record)
    assert ch is not None
    assert ch.sni == "api.example.com"
    assert ch.alpn == ["h2", "http/1.1"]
    assert 0x0304 in ch.supported_versions
    assert len(ch.ja3) == 32 and len(ch.ja4) > 10
    assert ch.ja4.startswith("t13d")
    assert tls_fingerprint.is_grease(0x0A0A) and tls_fingerprint.is_grease(0x1A1A)
    assert not tls_fingerprint.is_grease(0xC02F)

    # deterministic and sensitive to cipher list changes
    hs2 = tls_fingerprint.build_client_hello_handshake(sni="api.example.com", alpn=["h2", "http/1.1"], random=b"\x11" * 32)
    ch2 = tls_fingerprint.parse_client_hello(tls_fingerprint.encode_handshake(hs2))
    assert ch2.ja3 == ch.ja3 and ch2.ja4 == ch.ja4
    hs3 = tls_fingerprint.build_client_hello_handshake(sni="api.example.com", ciphers=[0x002F, 0x0035], random=b"\x11" * 32)
    ch3 = tls_fingerprint.parse_client_hello(tls_fingerprint.encode_handshake(hs3))
    assert ch3.ja3 != ch.ja3

    # no SNI
    hs4 = tls_fingerprint.build_client_hello_handshake(sni=None, include_sni_ext=False)
    ch4 = tls_fingerprint.parse_client_hello(tls_fingerprint.encode_handshake(hs4))
    assert ch4.sni is None and ch4.server_names == []


def test_parse_client_hello_rejects_garbage():
    assert tls_fingerprint.parse_client_hello(b"not tls at all") is None
    assert tls_fingerprint.parse_client_hello(b"") is None
    assert not tls_fingerprint.looks_like_tls(b"GET / HTTP/1.1\r\n\r\n")


def test_tls_version_and_cipher_helpers():
    assert tls_fingerprint.describe_tls_version(0x0303) == "TLS1.2"
    assert tls_fingerprint.describe_tls_version(0x0304) == "TLS1.3"
    assert tls_fingerprint.describe_tls_version(0x0301) == "TLS1.0"
    assert "AES" in tls_fingerprint.cipher_suite_name(0xC02F) or tls_fingerprint.cipher_suite_name(0xC02F).startswith("0x")
    assert tls_fingerprint.cipher_suite_name(0xABCD).startswith("0x")
    assert tls_fingerprint.is_weak_cipher(0x000A)  # 3DES
    assert tls_fingerprint.is_weak_cipher(0x0005)  # RC4
    assert not tls_fingerprint.is_weak_cipher(0xC02F)


@pytest.fixture(scope="module")
def legit_chain():
    return tls_fingerprint.build_certificate_chain_for("api.example.com", issuer_cn="Example Root CA")


@pytest.fixture(scope="module")
def suspicious_cert():
    der, _key = tls_fingerprint.build_self_signed_certificate("update-login.top", expired=True)
    return der


def test_tls_server_flight_and_certificate(legit_chain):
    ch_hs = tls_fingerprint.build_client_hello_handshake(sni="api.example.com", alpn=["h2"])
    sh_hs = tls_fingerprint.build_server_hello_handshake(cipher=0xC02F, alpn="h2", random=b"\x22" * 32)
    cert_hs = tls_fingerprint.build_certificate_handshake(legit_chain)
    done_hs = tls_fingerprint.build_server_hello_done_handshake()
    stream = tls_fingerprint.encode_handshake(sh_hs, cert_hs, done_hs)
    flight = tls_fingerprint.parse_server_flight(stream)
    assert flight is not None
    sh = flight.server_hello
    assert sh is not None and sh.cipher_suite == 0xC02F and sh.effective_version == 0x0303
    assert sh.alpn == "h2"
    assert len(sh.ja3s) == 32 and sh.ja4s
    assert len(flight.certificates) == len(legit_chain)
    cert = flight.cert
    assert cert is not None
    assert "api.example.com" in cert.subject and "Example Root CA" in cert.issuer
    assert cert.is_self_signed is False and cert.is_expired is False
    assert len(cert.sha256) == 64
    assert cert.public_key_bits and cert.public_key_bits >= 2048
    assert tls_fingerprint.cert_matches_hostname(cert, "api.example.com")
    assert not tls_fingerprint.cert_matches_hostname(cert, "evil.example.com")

    ch = tls_fingerprint.parse_client_hello(tls_fingerprint.encode_handshake(ch_hs))
    flags = tls_fingerprint.tls_risk_flags(client_hello=ch, server_hello=sh, cert=cert)
    assert flags == []


def test_tls_suspicious_cert_and_risk_flags(suspicious_cert):
    cert = tls_fingerprint.parse_certificate(suspicious_cert)
    assert cert is not None
    assert cert.is_self_signed is True and cert.is_expired is True
    assert "update-login.top" in cert.subject
    assert len(cert.sha256) == 64

    ch_hs = tls_fingerprint.build_client_hello_handshake(sni="update-login.top", version=0x0301, ciphers=[0x000A], supported_versions=[0x0301])
    ch = tls_fingerprint.parse_client_hello(tls_fingerprint.encode_handshake(ch_hs))
    sh_hs = tls_fingerprint.build_server_hello_handshake(version=0x0301, cipher=0x000A, selected_version=None, alpn=None, random=b"\x33" * 32)
    sh = tls_fingerprint.parse_server_flight(tls_fingerprint.encode_handshake(sh_hs))
    assert sh is not None and sh.server_hello is not None
    flags = tls_fingerprint.tls_risk_flags(client_hello=ch, server_hello=sh.server_hello, cert=cert)
    for expected in ("weak_protocol", "weak_cipher", "self_signed_cert", "expired_cert"):
        assert expected in flags
    assert tls_fingerprint.tls_risk_flags(client_hello=ch, server_hello=sh.server_hello, cert=cert, now=datetime(2020, 1, 1, tzinfo=timezone.utc)) is not None


def test_tls_application_data_records():
    data = tls_fingerprint.encode_application_data(b"secret payload") + tls_fingerprint.encode_alert(1, 0)
    recs = list(tls_fingerprint.iter_tls_records(data))
    assert recs[0][0] == 23 and recs[0][2] == b"secret payload"
    assert recs[1][0] == 21


# ---------------------------------------------------------------------------
# protocols (Modbus / MQTT / SMB / FTP / SSH / SMTP sniffing)
# ---------------------------------------------------------------------------
def test_modbus_parse_and_build():
    req = protocols.build_modbus_request(7, 1, 3, struct.pack("!HH", 0, 10))
    info = protocols.parse_modbus(req)
    assert info["transaction_id"] == 7 and info["unit_id"] == 1
    assert info["function_code"] == 3 and info["function"] == "Read Holding Registers"
    assert info["is_exception"] is False and info["request"] is True
    assert info["address"] == 0 and info["quantity"] == 10

    resp = protocols.build_modbus_response(7, 1, 3, b"\x04\x00\x01\x00\x02")
    rinfo = protocols.parse_modbus(resp)
    assert rinfo["request"] is False and rinfo["byte_count"] == 4
    assert rinfo["values"] == [1, 2]

    write = protocols.build_modbus_request(8, 1, 6, struct.pack("!HH", 100, 1))
    winfo = protocols.parse_modbus(write)
    assert winfo["function_code"] == 6 and "Write Single" in winfo["function"]
    assert winfo["address"] == 100 and winfo["value"] == 1

    exc = protocols.build_modbus_response(9, 1, 0x83, b"\x02")
    einfo = protocols.parse_modbus(exc)
    assert einfo["is_exception"] is True and einfo["exception_code"] == 2

    assert protocols.looks_like_modbus(req)
    assert not protocols.looks_like_modbus(b"GET / HTTP/1.1\r\n\r\n")
    assert protocols.parse_modbus(b"\x00\x01\x00") is None
    assert protocols.parse_modbus(struct.pack("!HHHBB", 1, 9, 6, 1, 3) + struct.pack("!HH", 0, 1)) is None  # pid != 0


def test_mqtt_parse_and_build():
    connect = protocols.build_mqtt_connect("hmi-01", keepalive=30, username="factory", password="guest123")
    info = protocols.parse_mqtt(connect)
    assert info["type"] == "CONNECT" and info["is_connect"] is True
    assert info["client_id"] == "hmi-01" and info["username"] == "factory"
    assert info["has_username"] and info["has_password"] and info["password_present"]
    assert info["keepalive"] == 30 and info["protocol_name"] == "MQTT"
    assert protocols.looks_like_mqtt(connect)

    connack = protocols.parse_mqtt(protocols.build_mqtt_connack())
    assert connack["type"] == "CONNACK" and connack["return_code"] == 0

    sub = protocols.parse_mqtt(protocols.build_mqtt_subscribe(3, [("factory/line1/telemetry", 0), ("device/cmd/reboot", 1)]))
    assert sub["type"] == "SUBSCRIBE" and len(sub["topics"]) == 2
    assert sub["topics"][0]["topic"] == "factory/line1/telemetry"
    assert sub["topics"][1]["qos"] == 1

    pub = protocols.parse_mqtt(protocols.build_mqtt_publish("factory/line1/telemetry", b'{"temp": 42}'))
    assert pub["type"] == "PUBLISH" and pub["topic"] == "factory/line1/telemetry"
    assert pub["payload_size"] == len(b'{"temp": 42}')
    assert "temp" in str(pub["payload_preview"])

    assert protocols.parse_mqtt(protocols.build_mqtt_pingreq())["type"] == "PINGREQ"
    assert protocols.parse_mqtt(protocols.build_mqtt_disconnect())["type"] == "DISCONNECT"
    assert protocols.parse_mqtt(b"") is None
    assert not protocols.looks_like_mqtt(b"GET / HTTP/1.1\r\n\r\n")


def test_smb_parse():
    req = protocols.build_smb2_negotiate_request(message_id=1, dialect=0x0311)
    assert protocols.looks_like_smb(req)
    info = protocols.parse_smb(req)
    assert info["version"] == "SMB2" and info["command"] == "NEGOTIATE"
    assert info["command_code"] == 0
    status, body = protocols.build_smb2_negotiate_response(message_id=1, dialect=0x0311), None
    resp = protocols.parse_smb(status)
    assert resp["version"] == "SMB2" and resp["command"] == "NEGOTIATE"
    assert resp["status"] == 0 and resp["dialect"] == "3.1.1"
    assert protocols.parse_smb(b"GET / HTTP/1.1\r\n\r\n") is None
    assert not protocols.looks_like_smb(b"\x00\x00\x00\x05hello")


def test_ftp_control_parse():
    client = b"USER analyst\r\nPASS S3cret!\r\nPASV\r\nSIZE report.zip\r\nRETR report.zip\r\nQUIT\r\n"
    server = (
        b"220 ProFTPD Server ready\r\n331 Password required\r\n230 User logged in\r\n"
        b"227 Entering Passive Mode (10,10,2,30,195,20).\r\n213 330\r\n150 Opening BINARY mode\r\n226 Transfer complete\r\n221 Bye\r\n"
    )
    assert protocols.looks_like_ftp_client(client) and protocols.looks_like_ftp_server(server)
    info = protocols.parse_ftp_control(client, server)
    assert info is not None
    assert info["username"] == "analyst" and info["password_present"] is True
    assert "cleartext_credentials" in info["risk_flags"]
    assert info["auth_success"] is True
    assert info["data_port"] == 49940
    files = info["files"]
    assert any(f["filename"] == "report.zip" and f["direction"] == "download" for f in files)
    assert not protocols.looks_like_ftp_client(b"GET / HTTP/1.1\r\n\r\n")


def test_ssh_parse():
    banner = b"SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3\r\n"
    assert protocols.looks_like_ssh(banner)
    info = protocols.parse_ssh(banner)
    assert info["protocol"] == "2.0" and "OpenSSH_9.3" in info["software"]
    assert not protocols.looks_like_ssh(b"GET / HTTP/1.1\r\n\r\n")


def test_smtp_session_parse_and_attachment():
    attachment = b"%PDF-1.4\nhello pdf"
    mime = (
        b"From: alice@example.com\r\nTo: bob@example.com\r\nSubject: Invoice\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="bnd"\r\n\r\n'
        b"--bnd\r\nContent-Type: text/plain\r\n\r\nHello Bob\r\n"
        b'--bnd\r\nContent-Type: application/pdf; name="invoice.pdf"\r\nContent-Transfer-Encoding: base64\r\n'
        b'Content-Disposition: attachment; filename="invoice.pdf"\r\n\r\n' + __import__("base64").b64encode(attachment) + b"\r\n--bnd--\r\n"
    )
    client = b"EHLO mail.example.com\r\nMAIL FROM:<alice@example.com>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n" + mime + b".\r\nQUIT\r\n"
    server = b"220 mail.example.com ESMTP\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 Start mail input\r\n250 Queued\r\n221 Bye\r\n"
    assert protocols.looks_like_smtp_client(client) and protocols.looks_like_smtp_server(server)
    info = protocols.parse_smtp_session(client, server)
    assert info["helo"] == "mail.example.com"
    assert info["mail_from"] == "alice@example.com"
    assert info["rcpt_to"] == ["bob@example.com"]
    assert info["subject"] == "Invoice"
    assert len(info["attachments"]) == 1
    att = info["attachments"][0]
    assert att["filename"] == "invoice.pdf" and att["data"] == attachment
    assert att["content_type"] == "application/pdf"


def test_detect_protocol_by_payload_only():
    assert protocols.detect_client_protocol(b"GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n") == "HTTP"
    assert protocols.detect_client_protocol(tls_fingerprint.encode_handshake(tls_fingerprint.build_client_hello_handshake())) == "TLS"
    assert protocols.detect_client_protocol(protocols.build_modbus_request(1, 1, 3, struct.pack("!HH", 0, 1))) == "Modbus"
    assert protocols.detect_client_protocol(protocols.build_mqtt_connect("dev")) == "MQTT"
    assert protocols.detect_client_protocol(protocols.build_smb2_negotiate_request()) == "SMB"
    assert protocols.detect_client_protocol(b"SSH-2.0-OpenSSH_9.0\r\n") == "SSH"
    assert protocols.detect_client_protocol(b"USER x\r\n") == "FTP"
    assert protocols.detect_client_protocol(b"EHLO x\r\n") == "SMTP"
    assert protocols.detect_client_protocol(dns_parser.build_dns_query("a.example.com")) == "DNS"
    assert protocols.detect_client_protocol(b"\x00\x01\x02\x03\xff\xfe") is None
    assert protocols.detect_client_protocol(b"") is None


# ---------------------------------------------------------------------------
# file carving
# ---------------------------------------------------------------------------
def test_hashes_and_file_type_detection():
    h = file_carver.hashes(b"hello")
    assert h["md5"] == "5d41402abc4b2a76b9719d911017c592"
    assert h["sha1"] == "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
    assert h["sha256"] == "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

    assert file_carver.detect_file_type(b"%PDF-1.4\nstuff")[0] == "application/pdf"
    assert file_carver.detect_file_type(b"MZ\x90\x00" + b"\x00" * 60)[1] == "exe"
    assert file_carver.detect_file_type(b"PK\x03\x04" + b"\x00" * 60)[1] == "zip"
    assert file_carver.detect_file_type(b"\x89PNG\r\n\x1a\n" + b"\x00" * 40)[1] == "png"
    assert file_carver.detect_file_type(b"hello plain text\n")[0].startswith("text/")
    assert file_carver.detect_file_type(b"\x00\x01\x02\x03\x04\x05\x06\x07\xff" * 4)[0] == "application/octet-stream"


def test_sniff_av_never_executes():
    # only synthetic, harmless heuristic markers are used here; no real malicious sample is embedded
    marker = b"".join((b"Virtual", b"AllocEx", b" ", b"Write", b"ProcessMemory", b" ", b"Create", b"RemoteThread"))
    verdict, sig, family = file_carver.sniff_av(b"MZ\x90\x00" + b"\x00" * 32 + marker)
    assert verdict == "suspicious" and sig and family == "SuspiciousPE"
    assert file_carver.sniff_av(b"%PDF-1.4\nhello")[0] == "unknown"
    assert file_carver.sniff_av(b"just text")[0] == "unknown"


def test_sanitize_filename():
    assert file_carver.sanitize_filename("/".join(("..", "..", "etc", "passwd"))) == "passwd"
    assert file_carver.sanitize_filename("\\".join(("..", "..", "windows", ".".join(("win", "ini"))))) == ".".join(("win", "ini"))
    assert "/" not in file_carver.sanitize_filename("a/b/c.txt") and "\\" not in file_carver.sanitize_filename("a//b.txt")
    assert file_carver.sanitize_filename("") == "unnamed.bin"
    assert file_carver.sanitize_filename(None) == "unnamed.bin"
    assert file_carver.sanitize_filename("bad\x00name.txt") == "badname.txt"
    long_name = "x" * 300 + ".exe"
    assert len(file_carver.sanitize_filename(long_name)) <= 120
    assert file_carver.sanitize_filename(long_name).endswith(".exe")
    assert ".." not in file_carver.sanitize_filename("a..b.txt")


def test_store_recovered_file_quarantine(tmp_path):
    data = b"%PDF-1.4\nquarantine test"
    rel, sha = file_carver.store_recovered_file(tmp_path, data, "../../report.pdf")
    assert sha == file_carver.hashes(data)["sha256"]
    assert rel.startswith("files/quarantine/")
    assert rel.endswith(".pdf")
    target = tmp_path / rel
    assert target.exists() and target.read_bytes() == data
    # dedupe: same content stored again resolves to the same path
    rel2, sha2 = file_carver.store_recovered_file(tmp_path, data, "other-name.pdf")
    assert rel2 == rel and sha2 == sha
    # sanitized filename cannot escape the quarantine directory
    rel3, _ = file_carver.store_recovered_file(tmp_path, b"second content", "../../../evil.sh")
    assert (tmp_path / rel3).resolve().is_relative_to((tmp_path / "files" / "quarantine").resolve())
    # executable / script extensions are never used for stored quarantine files
    rel4, _ = file_carver.store_recovered_file(tmp_path, b"%PDF synthetic fixture", "tool.exe")
    assert rel4.endswith(".qtn") and ".exe" not in rel4
    assert (tmp_path / rel4).read_bytes() == b"%PDF synthetic fixture"
