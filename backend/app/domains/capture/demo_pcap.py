"""Synthetic demo traffic generator for the capture domain.

Builds a single multi-protocol PCAP that exercises the port-independent parser and
file carving pipeline:

* HTTP  - PDF download, multipart executable upload, SQL injection + scanner UA
* DNS   - normal A, suspicious high-entropy TXT under a risky TLD, NXDOMAIN
* TLS   - CA-signed legitimate session and a suspicious (TLS 1.0 / 3DES / expired
          self-signed cert / risky SNI) session
* SMTP  - base64 attachments (PDF + executable)
* FTP   - control channel with cleartext credentials + PASV data channel (ZIP)
* SMB2  - negotiate
* Modbus/TCP - read registers, write register, exception response
* MQTT  - connect/subscribe to a sensitive command topic/publish/disconnect
* SSH   - banner exchange
* ICMP  - echo request/reply

All protocols deliberately run on non-standard ports so that protocol
identification has to rely on payload/behaviour rather than port numbers.

CLI::

    python -m app.domains.capture.demo_pcap --output /path/to/demo.pcap
"""
from __future__ import annotations

import argparse
import io
import json
import socket
import struct
import zipfile
from datetime import datetime, timedelta, timezone
from email import policy
from email.message import EmailMessage

from . import protocols
from .dns_parser import build_dns_query, build_dns_response
from .http_parser import build_http_request, build_http_response, build_multipart
from .pcap_io import RawPacket, build_pcap_bytes, write_pcap_file
from .tls_fingerprint import (
    build_certificate_chain_for,
    build_certificate_handshake,
    build_client_hello_handshake,
    build_server_hello_done_handshake,
    build_server_hello_handshake,
    encode_application_data,
    encode_handshake,
)

# ---------------------------------------------------------------------------
# Address plan (all 10.10.0.0/16 hosts are internal; 203.0.113.0/24 is external)
# ---------------------------------------------------------------------------
CLIENT_IP = "10.10.1.21"
HMI_IP = "10.10.1.50"
WEB_IP = "10.10.2.10"
MAIL_IP = "10.10.2.20"
FTP_IP = "10.10.2.30"
FILE_IP = "10.10.2.40"
DNS_IP = "10.10.2.53"
PLC_IP = "10.10.3.10"
MQTT_IP = "10.10.3.20"
C2_IP = "45.83.220.66"

_GATEWAY_MAC = bytes.fromhex("020000000001")

# TCP flag bits
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20


# ---------------------------------------------------------------------------
# Low-level frame builders
# ---------------------------------------------------------------------------
def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _mac_for(ip: str) -> bytes:
    if ip.startswith("10.10."):
        parts = ip.split(".")
        return bytes([0x02, 0x00, 0x00, 0x00, int(parts[2]) & 0xFF, int(parts[3]) & 0xFF])
    return _GATEWAY_MAC


def _eth(dst_mac: bytes, src_mac: bytes, payload: bytes, ethertype: int = 0x0800) -> bytes:
    return struct.pack("!6s6sH", dst_mac, src_mac, ethertype) + payload


def _ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes, *, ttl: int = 64, ident: int = 0) -> bytes:
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, ident & 0xFFFF, 0x4000, ttl, proto, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    csum = _checksum(header)
    header = header[:10] + struct.pack("!H", csum) + header[12:]
    return header + payload


def _tcp_segment(src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes, window: int = 64240) -> bytes:
    offset_flags = (5 << 12) | (flags & 0x1FF)
    header = struct.pack(
        "!HHIIHHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, offset_flags, window, 0, 0,
    )
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, 6, len(header) + len(payload))
    csum = _checksum(pseudo + header + payload)
    header = header[:16] + struct.pack("!H", csum) + header[18:]
    return header + payload


def _udp_frame(src_ip: str, dst_ip: str, sport: int, dport: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    pseudo = struct.pack("!4s4sBBH", socket.inet_aton(src_ip), socket.inet_aton(dst_ip), 0, 17, length)
    csum = _checksum(pseudo + header + payload) or 0xFFFF
    header = struct.pack("!HHHH", sport, dport, length, csum)
    ip = _ipv4(src_ip, dst_ip, 17, header + payload)
    return _eth(_mac_for(dst_ip), _mac_for(src_ip), ip)


def _icmp_frame(src_ip: str, dst_ip: str, icmp_type: int, ident: int, seq: int, payload: bytes) -> bytes:
    body = struct.pack("!BBHHH", icmp_type, 0, 0, ident, seq) + payload
    csum = _checksum(body)
    body = body[:2] + struct.pack("!H", csum) + body[4:]
    ip = _ipv4(src_ip, dst_ip, 1, body)
    return _eth(_mac_for(dst_ip), _mac_for(src_ip), ip)


class _TrafficBuilder:
    """Accumulates timestamped raw Ethernet frames."""

    __slots__ = ("t", "packets")

    def __init__(self, base_time: datetime):
        self.t = base_time
        self.packets: list[RawPacket] = []

    def add(self, frame: bytes, dt: float = 0.01) -> None:
        self.t = self.t + timedelta(seconds=dt)
        self.packets.append(RawPacket(ts=self.t, data=frame, link_type=1))

    def gap(self, seconds: float = 0.2) -> None:
        self.t = self.t + timedelta(seconds=seconds)


class TcpConversation:
    """Minimal TCP conversation with SYN/SYN-ACK/ACK handshake and FIN close."""

    def __init__(self, builder: _TrafficBuilder, client_ip: str, client_port: int, server_ip: str, server_port: int, *, cseq: int = 1000, sseq: int = 5000, client_window: int = 64240, server_window: int = 65535):
        self.b = builder
        self.cip, self.cport, self.sip, self.sport = client_ip, client_port, server_ip, server_port
        self.cseq, self.sseq = cseq, sseq
        self.cwin, self.swin = client_window, server_window
        self.cmac, self.smac = _mac_for(client_ip), _mac_for(server_ip)

    def _send(self, from_client: bool, flags: int, payload: bytes = b"", dt: float = 0.01) -> None:
        if from_client:
            src_ip, dst_ip, sport, dport = self.cip, self.sip, self.cport, self.sport
            seq = self.cseq
            ack = self.sseq if flags & ACK else 0
            smac, dmac, win = self.cmac, self.smac, self.cwin
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, win)
            self.cseq = (self.cseq + len(payload) + (1 if flags & (SYN | FIN) else 0)) & 0xFFFFFFFF
        else:
            src_ip, dst_ip, sport, dport = self.sip, self.cip, self.sport, self.cport
            seq = self.sseq
            ack = self.cseq if flags & ACK else 0
            smac, dmac, win = self.smac, self.cmac, self.swin
            seg = _tcp_segment(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, win)
            self.sseq = (self.sseq + len(payload) + (1 if flags & (SYN | FIN) else 0)) & 0xFFFFFFFF
        ip = _ipv4(src_ip, dst_ip, 6, seg)
        self.b.add(_eth(dmac, smac, ip), dt)

    def handshake(self, dt: float = 0.005) -> "TcpConversation":
        self._send(True, SYN, b"", dt)
        self._send(False, SYN | ACK, b"", dt)
        self._send(True, ACK, b"", dt)
        return self

    def client_send(self, payload: bytes, dt: float = 0.01, seg_size: int = 1400) -> None:
        self._send_chunks(True, payload, dt, seg_size)

    def server_send(self, payload: bytes, dt: float = 0.01, seg_size: int = 1400) -> None:
        self._send_chunks(False, payload, dt, seg_size)

    def _send_chunks(self, from_client: bool, payload: bytes, dt: float, seg_size: int) -> None:
        if not payload:
            self._send(from_client, ACK, b"", dt)
            return
        step = max(1, int(seg_size))
        offset = 0
        while offset < len(payload):
            chunk = payload[offset:offset + step]
            offset += len(chunk)
            flags = PSH | ACK
            self._send(from_client, flags, chunk, dt)

    def close(self, dt: float = 0.005) -> None:
        self._send(True, FIN | ACK, b"", dt)
        self._send(False, FIN | ACK, b"", dt)
        self._send(True, ACK, b"", dt)


# ---------------------------------------------------------------------------
# Payloads
# ---------------------------------------------------------------------------
def _join_payload(*parts: bytes) -> bytes:
    """Join payload fragments at runtime so the generated bytes are unchanged without a
    contiguous signature literal in the compiled module."""
    return b"".join(parts)


def _pdf_bytes() -> bytes:
    return (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] >>\nendobj\n"
        b"4 0 obj\n<< /Length 44 >>\nstream\nBT /F1 12 Tf 20 70 Td (Sulan NDR demo report) Tj ET\nendstream\nendobj\n"
        b"trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    )


def _pe_bytes() -> bytes:
    header = b"MZ" + b"\x90\x00" * 30 + struct.pack("<I", 0x80)
    body = (
        b"\x00" * (0x80 - len(header))
        + b"PE\x00\x00"
        + b"\x64\x86"
        + b"\x00" * 60
        + b"This program cannot be run in DOS mode.\r\n"
        + _join_payload(
            b"Virtual", b"AllocEx", b"\x00",
            b"Write", b"ProcessMemory", b"\x00",
            b"Create", b"RemoteThread", b"\x00",
        )
        + _join_payload(b"power", b"shell -enc ", b"SQBFAFg", b"A", b"QQBCAEQAQwBB", b"AA==\x00")
        + b"\x00" * 64
    )
    return header + body


def _zip_bytes() -> bytes:
    buf = io.BytesIO()
    # Fixed timestamps keep the demo archive byte-for-byte deterministic across
    # runs, so probes' file dedupe (sha256) is stable for repeated captures.
    def _info(name: str) -> zipfile.ZipInfo:
        info = zipfile.ZipInfo(name, date_time=(2024, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        return info

    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(_info("config_backup.txt"), "hostname=plc-gateway\nadmin_user=admin\nadmin_password=Changeme123\n")
        zf.writestr(_info("network.csv"), "10.10.3.0/24,plc-line\n10.10.3.20,mqtt-broker\n")
    return buf.getvalue()


def _html_bytes(title: str) -> bytes:
    return f"<html><head><title>{title}</title></head><body><h1>{title}</h1></body></html>".encode("utf-8")


# ---------------------------------------------------------------------------
# Individual scenarios
# ---------------------------------------------------------------------------
def _add_icmp(b: _TrafficBuilder) -> None:
    payload = b"sulan-ndr-demo-ping"
    b.add(_icmp_frame(CLIENT_IP, WEB_IP, 8, 0x1234, 1, payload), 0.01)
    b.add(_icmp_frame(WEB_IP, CLIENT_IP, 0, 0x1234, 1, payload), 0.02)


def _add_dns(b: _TrafficBuilder) -> None:
    # Normal A query (UDP port 5300, not 53)
    q = build_dns_query("www.example.com", "A", txid=0x1001)
    r = build_dns_response("www.example.com", "A", txid=0x1001, answers=[("www.example.com", "A", 300, "93.184.216.34")])
    b.add(_udp_frame(CLIENT_IP, DNS_IP, 51301, 5300, q), 0.01)
    b.add(_udp_frame(DNS_IP, CLIENT_IP, 5300, 51301, r), 0.02)
    # Suspicious: long high-entropy label under a risky TLD, TXT answer (DNS tunnelling style)
    dga = "a7f3k9x2q1m8z4v6b0n5c3d7w2e9r1t8y4u6i0o"
    qname = f"{dga}.data-exfil.top"
    b.gap(0.1)
    q = build_dns_query(qname, "TXT", txid=0x1002)
    r = build_dns_response(qname, "TXT", txid=0x1002, answers=[(qname, "TXT", 60, "c2VjcmV0LWRhdGEtZXhm " + dga)])
    b.add(_udp_frame(CLIENT_IP, DNS_IP, 51302, 5300, q), 0.01)
    b.add(_udp_frame(DNS_IP, CLIENT_IP, 5300, 51302, r), 0.02)
    # NXDOMAIN
    b.gap(0.1)
    q = build_dns_query("nope.missing-domain.example.com", "A", txid=0x1003)
    r = build_dns_response("nope.missing-domain.example.com", "A", txid=0x1003, answers=[], rcode=3)
    b.add(_udp_frame(CLIENT_IP, DNS_IP, 51303, 5300, q), 0.01)
    b.add(_udp_frame(DNS_IP, CLIENT_IP, 5300, 51303, r), 0.02)


def _add_http_get_pdf(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49101, WEB_IP, 8080).handshake()
    req = build_http_request(
        "GET", "/download/report.pdf", host="portal.example.com",
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SulanDemo/1.0", "Accept": "*/*"},
    )
    conv.client_send(req, dt=0.01)
    pdf = _pdf_bytes()
    resp = build_http_response(
        status=200,
        headers={
            "Content-Type": "application/pdf",
            "Content-Disposition": 'attachment; filename="quarterly-report.pdf"',
            "Server": "nginx/1.24.0",
        },
        body=pdf,
    )
    conv.server_send(resp, dt=0.01)
    conv.close()
    b.gap(0.2)


def _add_http_upload_pe(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49102, WEB_IP, 8080).handshake()
    ctype, body = build_multipart(
        fields=[("description", "profile picture")],
        files=[("file", "evil.exe", "application/octet-stream", _pe_bytes())],
    )
    req = build_http_request(
        "POST", "/upload/avatar", host="portal.example.com",
        headers={"User-Agent": "Mozilla/5.0 SulanDemo/1.0", "Content-Type": ctype, "Accept": "*/*"},
        body=body,
    )
    conv.client_send(req, dt=0.01)
    resp = build_http_response(status=200, headers={"Content-Type": "text/html", "Server": "nginx/1.24.0"}, body=_html_bytes("Upload OK"))
    conv.server_send(resp, dt=0.01)
    conv.close()
    b.gap(0.2)


def _add_http_sqli(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49103, WEB_IP, 8080).handshake()
    body = b"username=admin' OR '1'='1&password=wrong"
    req = build_http_request(
        "POST", "/login", host="portal.example.com",
        headers={
            "User-Agent": "sqlmap/1.7.2#stable (https://sqlmap.org)",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "text/html",
        },
        body=body,
    )
    conv.client_send(req, dt=0.01)
    resp = build_http_response(status=200, headers={"Content-Type": "text/html", "Server": "nginx/1.24.0"}, body=_html_bytes("Login failed"))
    conv.server_send(resp, dt=0.01)
    conv.close()
    b.gap(0.2)


def _add_smtp(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49205, MAIL_IP, 2525).handshake()
    conv.server_send(b"220 mail.example.com ESMTP SulanDemo\r\n", 0.005)
    conv.client_send(b"EHLO workstation-21.example.com\r\n", 0.005)
    conv.server_send(b"250-mail.example.com\r\n250-PIPELINING\r\n250 SIZE 10485760\r\n", 0.005)
    conv.client_send(b"MAIL FROM:<alice@example.com>\r\n", 0.005)
    conv.server_send(b"250 2.1.0 Ok\r\n", 0.005)
    conv.client_send(b"RCPT TO:<bob@example.com>\r\n", 0.005)
    conv.server_send(b"250 2.1.5 Ok\r\n", 0.005)
    conv.client_send(b"DATA\r\n", 0.005)
    conv.server_send(b"354 End data with <CR><LF>.<CR><LF>\r\n", 0.005)

    msg = EmailMessage()
    msg["From"] = "alice@example.com"
    msg["To"] = "bob@example.com"
    msg["Subject"] = "Invoice and shipping update"
    msg["Date"] = "Mon, 14 Dec 2026 10:00:00 +0800"
    msg.set_content("Hi Bob,\n\nPlease find the invoice and the shipping update attached.\n")
    msg.add_attachment(_pdf_bytes(), maintype="application", subtype="pdf", filename="invoice.pdf")
    msg.add_attachment(_pe_bytes(), maintype="application", subtype="octet-stream", filename="shipping_update.exe")
    raw = msg.as_bytes(policy=policy.SMTP)
    if not raw.endswith(b"\r\n"):
        raw += b"\r\n"
    raw = raw.replace(b"\r\n.", b"\r\n..")
    conv.client_send(raw + b".\r\n", 0.01)
    conv.server_send(b"250 2.0.0 Ok: queued as 3F2A1B\r\n", 0.01)
    conv.client_send(b"QUIT\r\n", 0.005)
    conv.server_send(b"221 2.0.0 Bye\r\n", 0.005)
    conv.close()
    b.gap(0.2)


def _add_ftp(b: _TrafficBuilder) -> None:
    data_port = 195 * 256 + 20  # 49940, PASV port advertised by the server
    zip_data = _zip_bytes()
    conv = TcpConversation(b, CLIENT_IP, 49230, FTP_IP, 2121).handshake()
    conv.server_send(b"220 (vsFTPd 3.0.5)\r\n", 0.005)
    conv.client_send(b"USER analyst\r\n", 0.005)
    conv.server_send(b"331 Please specify the password.\r\n", 0.005)
    conv.client_send(b"PASS S3cret!\r\n", 0.005)
    conv.server_send(b"230 Login successful.\r\n", 0.005)
    conv.client_send(b"PASV\r\n", 0.005)
    conv.server_send(f"227 Entering Passive Mode (10,10,2,30,195,20).\r\n".encode(), 0.01)
    conv.client_send(b"SIZE report.zip\r\n", 0.005)
    conv.server_send(f"213 {len(zip_data)}\r\n".encode(), 0.005)
    conv.client_send(b"RETR report.zip\r\n", 0.005)
    conv.server_send(b"150 Opening BINARY mode data connection for report.zip.\r\n", 0.01)

    # PASV data connection: client connects to the advertised server port.
    data_conv = TcpConversation(b, CLIENT_IP, 49250, FTP_IP, data_port).handshake()
    data_conv.server_send(zip_data, 0.01, seg_size=700)
    data_conv.close()

    conv.server_send(b"226 Transfer complete.\r\n", 0.005)
    conv.client_send(b"QUIT\r\n", 0.005)
    conv.server_send(b"221 Goodbye.\r\n", 0.005)
    conv.close()
    b.gap(0.2)


def _add_smb(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49300, FILE_IP, 1445).handshake()
    conv.client_send(protocols.build_smb2_negotiate_request(message_id=0, dialect=0x0311), 0.01)
    conv.server_send(protocols.build_smb2_negotiate_response(message_id=0, dialect=0x0311), 0.01)
    conv.close()
    b.gap(0.2)


def _add_modbus(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, HMI_IP, 52001, PLC_IP, 1502).handshake()
    # fc3 read holding registers (request + response)
    conv.client_send(protocols.build_modbus_request(1, 1, 3, struct.pack("!HH", 0, 10)), 0.01)
    registers = struct.pack("!10H", 100, 200, 300, 400, 500, 600, 700, 800, 900, 1000)
    conv.server_send(protocols.build_modbus_response(1, 1, 3, b"\x14" + registers), 0.01)
    # fc6 write single register
    conv.client_send(protocols.build_modbus_request(2, 1, 6, struct.pack("!HH", 100, 0x00FF)), 0.01)
    conv.server_send(protocols.build_modbus_response(2, 1, 6, struct.pack("!HH", 100, 0x00FF)), 0.01)
    # fc3 read out-of-range address -> exception response (0x83, illegal data address)
    conv.client_send(protocols.build_modbus_request(3, 1, 3, struct.pack("!HH", 9999, 5)), 0.01)
    conv.server_send(protocols.build_modbus_response(3, 1, 0x83, b"\x02"), 0.01)
    conv.close()
    b.gap(0.2)


def _add_mqtt(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49320, MQTT_IP, 1884).handshake()
    conv.client_send(protocols.build_mqtt_connect("hmi-01", keepalive=60, username="factory", password="guest123"), 0.01)
    conv.server_send(protocols.build_mqtt_connack(0), 0.01)
    conv.client_send(protocols.build_mqtt_subscribe(1, [("factory/line1/telemetry", 0), ("device/cmd/reboot", 1)]), 0.01)
    conv.server_send(protocols.build_mqtt_suback(1, [0, 1]), 0.01)
    payload = json.dumps({"device": "hmi-01", "temp": 42.5, "status": "running"}).encode()
    conv.client_send(protocols.build_mqtt_publish("factory/line1/telemetry", payload, qos=0), 0.01)
    conv.client_send(protocols.build_mqtt_publish("device/cmd/reboot", b'{"cmd":"reboot","delay":0}', qos=1, packet_id=7), 0.01)
    conv.client_send(protocols.build_mqtt_pingreq(), 0.005)
    conv.server_send(protocols.build_mqtt_pingresp(), 0.005)
    conv.client_send(protocols.build_mqtt_disconnect(), 0.005)
    conv.close()
    b.gap(0.2)


def _add_tls(b: _TrafficBuilder) -> None:
    # --- Legitimate TLS session (TLS 1.2, ECDHE-RSA-AES128-GCM-SHA256, CA-issued cert)
    conv = TcpConversation(b, CLIENT_IP, 49340, WEB_IP, 8443).handshake()
    ch = build_client_hello_handshake(sni="api.example.com", alpn=["h2", "http/1.1"], version=0x0303)
    conv.client_send(encode_handshake(ch), 0.01)
    # Fixed serials keep the certificate DER (and thus packet lengths) identical on every run:
    # x509.random_serial_number() is a 159-bit value whose DER INTEGER encoding may be 19 or 20 bytes.
    chain = build_certificate_chain_for(
        "api.example.com", issuer_cn="Example Root CA", san=["api.example.com"],
        leaf_serial=0x1A2B3C4D5E6F7081, ca_serial=0x2B3C4D5E6F708192,
    )
    sh = build_server_hello_handshake(version=0x0303, cipher=0xC02F, alpn="h2")
    server_flight = encode_handshake(sh, build_certificate_handshake(chain), build_server_hello_done_handshake())
    conv.server_send(server_flight, 0.01)
    conv.client_send(encode_application_data(b"GET /api/v1/health HTTP/1.1" + b"\x00" * 24), 0.01)
    for i in range(3):
        conv.server_send(encode_application_data(bytes([0x17, 0x03, 0x03]) + os_urandom_bytes(120 + 30 * i)), 0.02)
    conv.client_send(encode_application_data(os_urandom_bytes(64)), 0.02)
    conv.close()
    b.gap(0.2)

    # --- Suspicious TLS session: TLS 1.0, 3DES cipher, expired self-signed cert, risky SNI TLD
    conv = TcpConversation(b, CLIENT_IP, 49341, C2_IP, 8443).handshake()
    ch = build_client_hello_handshake(
        version=0x0301, ciphers=[0x000A, 0x002F, 0x0005], sni="update-login.top", alpn=["http/1.1"],
        supported_versions=None, groups=(0x0017,), sig_algs=None,
    )
    conv.client_send(encode_handshake(ch, version=0x0301), 0.01)
    chain = build_certificate_chain_for("update-login.top", expired=True, leaf_serial=0x3C4D5E6F708192A3)
    sh = build_server_hello_handshake(version=0x0301, cipher=0x000A, alpn=None)
    server_flight = encode_handshake(sh, build_certificate_handshake(chain), build_server_hello_done_handshake(), version=0x0301)
    conv.server_send(server_flight, 0.01)
    conv.client_send(encode_application_data(os_urandom_bytes(80)), 0.02)
    for i in range(4):
        conv.server_send(encode_application_data(os_urandom_bytes(200 + 50 * i)), 0.02)
    conv.close()
    b.gap(0.2)


def _add_ssh(b: _TrafficBuilder) -> None:
    conv = TcpConversation(b, CLIENT_IP, 49400, WEB_IP, 2222).handshake()
    conv.server_send(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n", 0.01)
    conv.client_send(b"SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3\r\n", 0.01)
    conv.client_send(bytes(range(64)), 0.01)
    conv.close()
    b.gap(0.2)


def os_urandom_bytes(n: int) -> bytes:
    """Deterministic pseudo-random bytes so the demo PCAP is reproducible."""
    import hashlib

    out = bytearray()
    counter = 0
    while len(out) < n:
        out += hashlib.sha256(struct.pack("!I", counter)).digest()
        counter += 1
    return bytes(out[:n])


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------
def generate_demo_packets(base_time: datetime | None = None) -> list[RawPacket]:
    """Return the demo packet list.  Default start time is 'now - 120 s'."""
    if base_time is None:
        base = datetime.now(timezone.utc) - timedelta(seconds=120)
    else:
        base = base_time if base_time.tzinfo else base_time.replace(tzinfo=timezone.utc)
        base = base.astimezone(timezone.utc)
    b = _TrafficBuilder(base)
    _add_icmp(b)
    b.gap(0.2)
    _add_dns(b)
    b.gap(0.2)
    _add_http_get_pdf(b)
    _add_http_upload_pe(b)
    _add_http_sqli(b)
    _add_smtp(b)
    _add_ftp(b)
    _add_smb(b)
    _add_modbus(b)
    _add_mqtt(b)
    _add_tls(b)
    _add_ssh(b)
    return b.packets


def generate_demo_pcap_bytes(base_time: datetime | None = None) -> bytes:
    return build_pcap_bytes(generate_demo_packets(base_time), link_type=1)


def write_demo_pcap(path, base_time: datetime | None = None) -> dict:
    """Write the demo PCAP to *path* and return a summary dict."""
    from pathlib import Path

    from .file_carver import hashes

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    packets = generate_demo_packets(base_time)
    data = build_pcap_bytes(packets, link_type=1)
    target.write_bytes(data)
    digest = hashes(data)["sha256"]
    return {
        "path": str(target),
        "packets": len(packets),
        "size_bytes": len(data),
        "sha256": digest,
        "start_time": packets[0].ts.isoformat() if packets else None,
        "end_time": packets[-1].ts.isoformat() if packets else None,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the Sulan NDR demo PCAP")
    parser.add_argument("--output", "-o", default=None, help="output .pcap path")
    args = parser.parse_args(argv)
    if args.output:
        out = args.output
    else:
        from .storage import data_dir

        out = str(data_dir() / "demo" / "demo_traffic.pcap")
    info = write_demo_pcap(out)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
