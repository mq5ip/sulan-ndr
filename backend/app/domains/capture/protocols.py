"""Application-layer protocol identification (payload/behaviour based, never port based)
and parsers for SMTP / FTP / SMB / Modbus / MQTT / SSH."""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from email import policy as email_policy
from email.parser import BytesParser

from .dns_parser import looks_like_dns
from .http_parser import looks_like_http_request, looks_like_http_response
from .tls_fingerprint import looks_like_tls

APP_NAMES = (
    "HTTP", "DNS", "TLS", "SMTP", "FTP", "FTP-DATA", "SMB", "Modbus", "MQTT", "SSH", "ICMP", "Unknown",
)


def _first_line(data: bytes, limit: int = 512) -> str:
    idx = data.find(b"\n", 0, limit)
    line = data[:idx] if idx >= 0 else data[:limit]
    return line.rstrip(b"\r").decode("latin-1", errors="replace")


def _lines(data: bytes, limit: int = 200, max_len: int = 512) -> list[str]:
    out: list[str] = []
    for raw in data.splitlines():
        out.append(raw[:max_len].decode("latin-1", errors="replace"))
        if len(out) >= limit:
            break
    return out


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------
_SSH_RE = re.compile(r"^SSH-(\d+\.\d+)-(\S+)")


def looks_like_ssh(data: bytes) -> bool:
    return data.startswith(b"SSH-")


def parse_ssh(data: bytes) -> dict | None:
    if not data.startswith(b"SSH-"):
        return None
    line = _first_line(data)
    m = _SSH_RE.match(line)
    if not m:
        return None
    return {"banner": line[:128], "protocol": m.group(1), "software": m.group(2)[:64]}


# ---------------------------------------------------------------------------
# SMTP
# ---------------------------------------------------------------------------
_SMTP_CLIENT_TOKENS = {"EHLO", "HELO", "MAIL", "RCPT", "DATA", "RSET", "NOOP", "STARTTLS", "AUTH", "BDAT", "VRFY"}


def looks_like_smtp_client(data: bytes) -> bool:
    if not data:
        return False
    line = _first_line(data, 256)
    tok = line.split(" ", 1)[0].upper()
    if tok in ("EHLO", "HELO", "STARTTLS", "AUTH"):
        return True
    if tok == "MAIL":
        return line.upper().startswith("MAIL FROM:")
    if tok == "RCPT":
        return line.upper().startswith("RCPT TO:")
    if tok in ("DATA", "BDAT"):
        return True
    return False


def looks_like_smtp_server(data: bytes) -> bool:
    if not data:
        return False
    line = _first_line(data, 256)
    if line.startswith("220"):
        low = line.lower()
        return "smtp" in low or "esmtp" in low or "mail" in low
    return False


def parse_smtp_session(client_data: bytes, server_data: bytes) -> dict:
    info: dict = {
        "helo": None,
        "mail_from": None,
        "rcpt_to": [],
        "subject": None,
        "auth": None,
        "attachments": [],
        "commands": [],
        "server_banner": None,
        "message_size": 0,
    }
    clines = _lines(client_data, limit=400, max_len=1024)
    slines = _lines(server_data, limit=300, max_len=1024)
    for line in slines[:1]:
        if line.startswith("220"):
            info["server_banner"] = line[:200]
    for line in clines:
        if not line:
            continue
        tok = line.split(" ", 1)[0].upper()
        rest = line[len(tok) :].strip()
        if tok in _SMTP_CLIENT_TOKENS:
            info["commands"].append(tok)
            if tok in ("EHLO", "HELO"):
                info["helo"] = rest[:255]
            elif tok == "MAIL":
                m = re.search(r"<([^>]*)>", rest)
                info["mail_from"] = (m.group(1) if m else rest.replace("FROM:", "").strip())[:320]
            elif tok == "RCPT":
                m = re.search(r"<([^>]*)>", rest)
                info["rcpt_to"].append((m.group(1) if m else rest.replace("TO:", "").strip())[:320])
            elif tok == "AUTH":
                info["auth"] = rest.split(" ", 1)[0].upper()[:32]
            elif tok == "DATA":
                break
        elif tok in ("QUIT", "RSET", "NOOP"):
            info["commands"].append(tok)
            continue
    # ---- DATA section ----
    raw_msg = extract_smtp_data(client_data)
    if raw_msg is not None:
        info["message_size"] = len(raw_msg)
        try:
            msg = BytesParser(policy=email_policy.default).parsebytes(raw_msg)
        except Exception:  # noqa: BLE001
            msg = None
        if msg is not None:
            try:
                subject = msg.get("Subject")
                info["subject"] = str(subject)[:300] if subject is not None else None
            except Exception:  # noqa: BLE001
                info["subject"] = None
            try:
                for part in msg.walk():
                    if part.is_multipart():
                        continue
                    filename = part.get_filename()
                    disposition = part.get_content_disposition()
                    payload = part.get_payload(decode=True)
                    if payload is None:
                        raw_payload = part.get_payload()
                        payload = raw_payload.encode("utf-8", errors="replace") if isinstance(raw_payload, str) else b""
                    if filename or disposition == "attachment":
                        info["attachments"].append(
                            {
                                "filename": filename or "attachment.bin",
                                "content_type": part.get_content_type(),
                                "data": payload,
                                "size": len(payload),
                            }
                        )
            except Exception:  # noqa: BLE001
                pass
    return info


def extract_smtp_data(client_data: bytes) -> bytes | None:
    """Return the raw DATA message (dot-unstuffed, without the terminating dot)."""
    m = re.search(rb"(?m)^DATA\r?\n", client_data)
    if not m:
        return None
    rest = client_data[m.end() :]
    # terminator: CRLF . CRLF (or LF . LF)
    end = rest.find(b"\r\n.\r\n")
    if end >= 0:
        raw = rest[:end]
    else:
        end = rest.find(b"\n.\n")
        if end >= 0:
            raw = rest[:end]
        else:
            raw = rest
    # dot-unstuffing
    out = re.sub(rb"(?m)^\.\.", b".", raw)
    return out


# ---------------------------------------------------------------------------
# FTP
# ---------------------------------------------------------------------------
_FTP_COMMANDS = {
    "USER", "PASS", "ACCT", "CWD", "XCWD", "CDUP", "SMNT", "REIN", "PASV", "EPSV", "PORT", "EPRT", "TYPE",
    "STRU", "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR", "RNTO", "ABOR", "DELE", "RMD",
    "MKD", "PWD", "LIST", "NLST", "SITE", "SYST", "STAT", "HELP", "NOOP", "FEAT", "OPTS", "SIZE", "MDTM",
    "AUTH", "PBSZ", "PROT", "MLSD", "MLST",
}
_FTP_STRONG = {"USER", "PASS", "PASV", "EPSV", "RETR", "STOR", "CWD", "TYPE", "SYST", "FEAT", "PWD", "SIZE", "MDTM", "LIST", "NLST", "PORT", "EPRT", "OPTS", "PBSZ", "PROT", "REST", "APPE", "RNFR", "RNTO"}


def looks_like_ftp_client(data: bytes) -> bool:
    if not data:
        return False
    line = _first_line(data, 256)
    tok = line.split(" ", 1)[0].upper()
    if tok not in _FTP_COMMANDS:
        return False
    if tok in _FTP_STRONG:
        return True
    # QUIT/NOOP/STAT/HELP alone are ambiguous; require more evidence
    return False


def looks_like_ftp_server(data: bytes) -> bool:
    if not data:
        return False
    line = _first_line(data, 256)
    if not line.startswith("220"):
        return False
    low = line.lower()
    return "ftp" in low and "smtp" not in low


def parse_ftp_control(client_data: bytes, server_data: bytes) -> dict:
    info: dict = {
        "username": None,
        "password": None,
        "password_present": False,
        "commands": [],
        "responses": [],
        "auth_success": False,
        "cwd": None,
        "data_port": None,
        "files": [],
        "risk_flags": [],
        "server_banner": None,
    }
    slines = _lines(server_data, limit=400, max_len=1024)
    for line in slines[:1]:
        if line.startswith("220"):
            info["server_banner"] = line[:200]
    # server responses: (code, text)
    responses: list[tuple[str, str]] = []
    for line in slines:
        if line[:3].isdigit() and (len(line) == 3 or line[3] in " -"):
            responses.append((line[:3], line[4:] if len(line) > 4 else ""))
            if line[:3] == "230":
                info["auth_success"] = True
            elif line[:3] == "257":
                m = re.search(r'"([^"]+)"', line[4:])
                info["cwd"] = m.group(1)[:300] if m else line[4:300]
            elif line[:3] == "227":
                m = re.search(r"\((\d+),(\d+),(\d+),(\d+),(\d+),(\d+)\)", line)
                if m:
                    info["data_port"] = int(m.group(5)) * 256 + int(m.group(6))
            elif line[:3] == "229":
                m = re.search(r"\(\|\|\|(\d+)\|\)", line)
                if m:
                    info["data_port"] = int(m.group(1))
    info["responses"] = [{"code": c, "text": t[:200]} for c, t in responses[:100]]

    sizes: list[int] = []
    for c, t in responses:
        if c == "213":
            m = re.search(r"(\d+)", t)
            if m:
                sizes.append(int(m.group(1)))
    pending_sizes: list[str] = []
    for line in _lines(client_data, limit=400, max_len=1024):
        if not line:
            continue
        cmd, _, arg = line.partition(" ")
        cmd_u = cmd.upper()
        if cmd_u not in _FTP_COMMANDS:
            continue
        arg = arg.strip()
        info["commands"].append({"command": cmd_u, "argument": arg[:255]})
        if cmd_u == "USER":
            info["username"] = arg[:128] or None
        elif cmd_u == "PASS":
            info["password_present"] = True
            info["password"] = arg[:128] or None
        elif cmd_u == "SIZE":
            pending_sizes.append(arg[:255])
        elif cmd_u in ("RETR", "STOR", "APPE"):
            fname = arg[:255]
            size = None
            if pending_sizes:
                name = pending_sizes.pop(0)
                if name == fname and sizes:
                    size = sizes.pop(0)
            info["files"].append(
                {
                    "filename": fname,
                    "direction": "download" if cmd_u == "RETR" else "upload",
                    "size": size,
                }
            )
        if len(info["commands"]) >= 100:
            break
    if info["password_present"]:
        info["risk_flags"].append("cleartext_credentials")
    return info


# ---------------------------------------------------------------------------
# SMB
# ---------------------------------------------------------------------------
_SMB2_COMMANDS = {
    0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT", 4: "TREE_DISCONNECT", 5: "CREATE",
    6: "CLOSE", 7: "FLUSH", 8: "READ", 9: "WRITE", 10: "LOCK", 11: "IOCTL", 12: "CANCEL", 13: "ECHO",
    14: "QUERY_DIRECTORY", 15: "CHANGE_NOTIFY", 16: "QUERY_INFO", 17: "SET_INFO", 18: "OPLOCK_BREAK",
}
_SMB1_COMMANDS = {
    0x72: "NEGOTIATE", 0x73: "SESSION_SETUP", 0x75: "TREE_CONNECT", 0x04: "CLOSE", 0x06: "READ", 0x08: "WRITE",
    0x2E: "READ_ANDX", 0x2F: "WRITE_ANDX", 0x32: "TRANS2", 0x25: "TRANS", 0x71: "TREE_CONNECT_ANDX",
    0x74: "LOGOFF_ANDX", 0xA2: "NT_CREATE", 0xA0: "NT_TRANSACT",
}


def looks_like_smb(data: bytes) -> bool:
    if not data or len(data) < 8:
        return False
    if data[0:4] in (b"\xffSMB", b"\xfeSMB"):
        return True
    if data[0] in (0x00, 0x81) and data[4:8] in (b"\xffSMB", b"\xfeSMB"):
        return True
    return False


def parse_smb(data: bytes) -> dict | None:
    if not looks_like_smb(data):
        return None
    offset = 0
    nb_length = None
    if data[0:4] not in (b"\xffSMB", b"\xfeSMB"):
        offset = 4
        nb_length = int.from_bytes(data[1:4], "big")
    body = data[offset:]
    info: dict = {"nb_length": nb_length, "version": None, "command": None, "command_code": None}
    if body[:4] == b"\xffSMB":
        info["version"] = "SMB1"
        if len(body) >= 5:
            code = body[4]
            info["command_code"] = code
            info["command"] = _SMB1_COMMANDS.get(code, f"0x{code:02x}")
        if len(body) >= 9:
            info["status"] = struct.unpack_from("<I", body, 5)[0]
        if info["command"] == "NEGOTIATE" and len(body) >= 36:
            dialect_count = struct.unpack_from("<H", body, 32)[0]
            dialects = list(struct.unpack_from("<" + "H" * min(dialect_count, 8), body, 36)) if len(body) >= 36 + 2 * min(dialect_count, 8) else []
            info["dialects"] = [f"0x{d:04x}" for d in dialects]
    elif body[:4] == b"\xfeSMB":
        info["version"] = "SMB2"
        if len(body) >= 64:
            status = struct.unpack_from("<I", body, 8)[0]
            code, credit_req = struct.unpack_from("<HH", body, 12)
            info["status"] = status
            info["command_code"] = code
            info["command"] = _SMB2_COMMANDS.get(code, f"0x{code:02x}")
            info["credits"] = credit_req
            if code == 0 and len(body) >= 70:
                # NEGOTIATE response: body at 64, StructureSize=65, DialectRevision at 68
                size = struct.unpack_from("<H", body, 64)[0]
                if size == 65:
                    dialect = struct.unpack_from("<H", body, 68)[0]
                    info["dialect"] = {0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}.get(dialect, f"0x{dialect:04x}")
                elif size == 36 and len(body) >= 70:
                    count = struct.unpack_from("<H", body, 66)[0]
                    info["dialects"] = [f"0x{struct.unpack_from('<H', body, 108 + 2 * i)[0]:04x}" for i in range(min(count, 8)) if len(body) >= 110 + 2 * i]
    else:
        return None
    return info


def _smb2_header(command: int, *, message_id: int = 0, status: int = 0, flags: int = 0, credits: int = 1) -> bytes:
    hdr = bytearray(64)
    hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", hdr, 4, 64)  # StructureSize
    struct.pack_into("<H", hdr, 6, 1)  # CreditCharge
    struct.pack_into("<I", hdr, 8, status)
    struct.pack_into("<H", hdr, 12, command)
    struct.pack_into("<H", hdr, 14, credits)
    struct.pack_into("<I", hdr, 16, flags)
    struct.pack_into("<Q", hdr, 24, message_id)
    return bytes(hdr)


def _netbios(payload: bytes) -> bytes:
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def build_smb2_negotiate_request(message_id: int = 0, dialect: int = 0x0311) -> bytes:
    body = struct.pack("<HHHHI", 36, 1, 1, 0, 0) + bytes(range(16)) + b"\x00" * 8 + struct.pack("<H", dialect)
    return _netbios(_smb2_header(0, message_id=message_id, flags=1) + body + b"\x00" * 0)


def build_smb2_negotiate_response(message_id: int = 0, dialect: int = 0x0311) -> bytes:
    body = struct.pack("<HHH", 65, 1, dialect) + struct.pack("<H", 0) + bytes(range(16)) + struct.pack("<I", 0)
    body += struct.pack("<III", 8388608, 8388608, 8388608) + b"\x00" * 16 + struct.pack("<HHI", 128, 0, 0)
    body = body[:64].ljust(64, b"\x00")
    return _netbios(_smb2_header(0, message_id=message_id, flags=1) + body)


# ---------------------------------------------------------------------------
# Modbus/TCP
# ---------------------------------------------------------------------------
MODBUS_FUNCTIONS = {
    1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
    5: "Write Single Coil", 6: "Write Single Register", 7: "Read Exception Status", 8: "Diagnostics",
    15: "Write Multiple Coils", 16: "Write Multiple Registers", 20: "Read File Record",
    21: "Write File Record", 22: "Mask Write Register", 23: "Read/Write Multiple Registers",
    43: "Read Device Identification",
}
MODBUS_EXCEPTIONS = {
    1: "Illegal Function", 2: "Illegal Data Address", 3: "Illegal Data Value", 4: "Server Device Failure",
    5: "Acknowledge", 6: "Server Device Busy", 10: "Gateway Path Unavailable", 11: "Gateway Target Failed",
}


def parse_modbus(data: bytes) -> dict | None:
    if len(data) < 8:
        return None
    try:
        txid, pid, length, unit, fc = struct.unpack_from("!HHHBB", data, 0)
    except struct.error:
        return None
    if pid != 0 or length < 2 or length > 254:
        return None
    base = fc & 0x7F
    if base not in MODBUS_FUNCTIONS:
        return None
    if 6 + length > len(data) + 1:  # allow one byte of missing padding, MBAP length excludes its own 6 bytes
        return None
    is_exception = bool(fc & 0x80)
    info: dict = {
        "transaction_id": txid,
        "unit_id": unit,
        "function_code": fc,
        "function": MODBUS_FUNCTIONS[base],
        "is_exception": is_exception,
    }
    pdu = data[6 : 6 + length]
    params = pdu[2:] if len(pdu) > 2 else b""  # pdu[0]=unit, pdu[1]=fc
    if is_exception:
        code = params[0] if params else None
        info["exception_code"] = code
        info["exception"] = MODBUS_EXCEPTIONS.get(code, "Unknown")
        return info
    if base in (1, 2, 3, 4):
        if len(params) == 4:
            address, qty = struct.unpack_from("!HH", params, 0)
            info["request"] = True
            info["address"] = address
            info["quantity"] = qty
        elif len(params) >= 2 and params[0] == len(params) - 1:
            info["request"] = False
            info["byte_count"] = params[0]
            values = []
            for i in range(1, 1 + params[0] - (params[0] % 2), 2):
                values.append(struct.unpack_from("!H", params, i)[0])
                if len(values) >= 64:
                    break
            info["values"] = values
    elif base in (5, 6):
        if len(params) >= 4:
            address, value = struct.unpack_from("!HH", params, 0)
            info["address"] = address
            info["value"] = value
    elif base in (15, 16):
        if len(params) >= 4:
            address, qty = struct.unpack_from("!HH", params, 0)
            info["address"] = address
            info["quantity"] = qty
        if len(params) > 4:
            info["request"] = True
            info["byte_count"] = params[4]
    elif base == 23 and len(params) >= 8:
        read_addr, read_qty, write_addr, write_qty = struct.unpack_from("!HHHH", params, 0)
        info.update({"read_address": read_addr, "read_quantity": read_qty, "write_address": write_addr, "write_quantity": write_qty, "request": True})
    elif base == 22 and len(params) >= 6:
        address, and_mask, or_mask = struct.unpack_from("!HHH", params, 0)
        info.update({"address": address, "and_mask": and_mask, "or_mask": or_mask})
    return info


def looks_like_modbus(data: bytes) -> bool:
    return parse_modbus(data) is not None


def build_modbus_request(txid: int, unit: int, fc: int, params: bytes = b"") -> bytes:
    pdu = bytes([fc]) + params
    return struct.pack("!HHHB", txid, 0, 1 + len(pdu), unit) + pdu


def build_modbus_response(txid: int, unit: int, fc: int, params: bytes = b"") -> bytes:
    pdu = bytes([fc]) + params
    return struct.pack("!HHHB", txid, 0, 1 + len(pdu), unit) + pdu


# ---------------------------------------------------------------------------
# MQTT
# ---------------------------------------------------------------------------
_MQTT_PACKET_TYPES = {
    1: "CONNECT", 2: "CONNACK", 3: "PUBLISH", 4: "PUBACK", 5: "PUBREC", 6: "PUBREL", 7: "PUBCOMP",
    8: "SUBSCRIBE", 9: "SUBACK", 10: "UNSUBSCRIBE", 11: "UNSUBACK", 12: "PINGREQ", 13: "PINGRESP", 14: "DISCONNECT",
}


def _dec_varint(data: bytes, pos: int) -> tuple[int, int] | None:
    mult = 1
    value = 0
    for _ in range(4):
        if pos >= len(data):
            return None
        b = data[pos]
        pos += 1
        value += (b & 0x7F) * mult
        if not (b & 0x80):
            return value, pos
        mult *= 128
    return None


def _enc_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n > 0:
            b |= 0x80
        out.append(b)
        if n == 0:
            break
    return bytes(out)


def _mqtt_str(data: bytes, pos: int) -> tuple[str, int] | None:
    if pos + 2 > len(data):
        return None
    n = struct.unpack_from("!H", data, pos)[0]
    pos += 2
    if pos + n > len(data):
        return None
    return data[pos : pos + n].decode("utf-8", errors="replace"), pos + n


def parse_mqtt(data: bytes) -> dict | None:
    if not data:
        return None
    ptype = data[0] >> 4
    flags = data[0] & 0x0F
    if ptype not in _MQTT_PACKET_TYPES:
        return None
    dec = _dec_varint(data, 1)
    if dec is None:
        return None
    rem_len, pos = dec
    if rem_len > 16 * 1024 * 1024:
        return None
    if pos + rem_len > len(data):
        return None
    body = data[pos : pos + rem_len]
    info: dict = {"type": _MQTT_PACKET_TYPES[ptype], "type_code": ptype, "flags": flags, "remaining_length": rem_len}
    if ptype == 1:  # CONNECT
        p = 0
        r = _mqtt_str(body, p)
        if r is None:
            return None
        proto, p = r
        if proto not in ("MQTT", "MQIsdp"):
            return None
        if p + 4 > len(body):
            return None
        level, cflags = body[p], body[p + 1]
        keepalive = struct.unpack_from("!H", body, p + 2)[0]
        p += 4
        info.update({"protocol_name": proto, "protocol_level": level, "clean_session": bool(cflags & 0x02), "will_flag": bool(cflags & 0x04), "has_password": bool(cflags & 0x40), "has_username": bool(cflags & 0x80), "keepalive": keepalive, "is_connect": True})
        r = _mqtt_str(body, p)
        if r:
            info["client_id"], p = r
        if cflags & 0x04:
            for key in ("will_topic", "will_message"):
                r = _mqtt_str(body, p)
                if not r:
                    break
                info[key], p = r
        if cflags & 0x80:
            r = _mqtt_str(body, p)
            if r:
                info["username"], p = r
        if cflags & 0x40:
            r = _mqtt_str(body, p)
            if r:
                info["password_present"] = True
    elif ptype == 2 and len(body) >= 2:  # CONNACK
        info["session_present"] = bool(body[0] & 1)
        info["return_code"] = body[1]
    elif ptype == 3:  # PUBLISH
        qos = (flags >> 1) & 0x03
        p = 0
        r = _mqtt_str(body, 0)
        if r is None:
            return None
        topic, p = r
        packet_id = None
        if qos > 0:
            if p + 2 > len(body):
                return None
            packet_id = struct.unpack_from("!H", body, p)[0]
            p += 2
        payload = body[p:]
        info.update({"topic": topic, "qos": qos, "retain": bool(flags & 0x01), "dup": bool(flags & 0x08), "packet_id": packet_id, "payload_size": len(payload), "payload_preview": payload[:120].decode("utf-8", errors="replace")})
    elif ptype in (8, 10):  # SUBSCRIBE / UNSUBSCRIBE
        if len(body) < 2:
            return None
        info["packet_id"] = struct.unpack_from("!H", body, 0)[0]
        p = 2
        topics: list[dict] = []
        while p < len(body):
            r = _mqtt_str(body, p)
            if r is None:
                break
            topic, p = r
            qos = None
            if ptype == 8:
                if p >= len(body):
                    break
                qos = body[p] & 0x03
                p += 1
            topics.append({"topic": topic, "qos": qos})
        info["topics"] = topics
    elif ptype == 9:  # SUBACK
        if len(body) >= 2:
            info["packet_id"] = struct.unpack_from("!H", body, 0)[0]
            info["granted"] = list(body[2:])
    elif ptype in (4, 5, 6, 7, 11) and len(body) >= 2:
        info["packet_id"] = struct.unpack_from("!H", body, 0)[0]
    return info


def looks_like_mqtt(data: bytes) -> bool:
    if not data or (data[0] >> 4) != 1:
        return False
    parsed = parse_mqtt(data)
    return bool(parsed and parsed.get("is_connect"))


def _mqtt_packet(first_byte: int, body: bytes) -> bytes:
    return bytes([first_byte]) + _enc_varint(len(body)) + body


def _mqtt_str_bytes(s: str | bytes) -> bytes:
    b = s.encode("utf-8") if isinstance(s, str) else s
    return struct.pack("!H", len(b)) + b


def build_mqtt_connect(client_id: str = "sulan-demo", *, keepalive: int = 60, username: str | None = None, password: str | None = None, protocol_level: int = 4, clean_session: bool = True) -> bytes:
    flags = 0x02 if clean_session else 0
    payload = _mqtt_str_bytes(client_id)
    if username is not None:
        flags |= 0x80
        payload += _mqtt_str_bytes(username)
    if password is not None:
        flags |= 0x40
        payload += _mqtt_str_bytes(password)
    body = _mqtt_str_bytes("MQTT") + bytes([protocol_level, flags]) + struct.pack("!H", keepalive) + payload
    return _mqtt_packet(0x10, body)


def build_mqtt_connack(return_code: int = 0, session_present: bool = False) -> bytes:
    return _mqtt_packet(0x20, bytes([1 if session_present else 0, return_code]))


def build_mqtt_subscribe(packet_id: int, topics: list[tuple[str, int]] | list[str]) -> bytes:
    body = struct.pack("!H", packet_id)
    for t in topics:
        if isinstance(t, tuple):
            topic, qos = t
        else:
            topic, qos = t, 0
        body += _mqtt_str_bytes(topic) + bytes([qos & 0x03])
    return _mqtt_packet(0x82, body)


def build_mqtt_suback(packet_id: int, granted: list[int]) -> bytes:
    return _mqtt_packet(0x90, struct.pack("!H", packet_id) + bytes(granted))


def build_mqtt_publish(topic: str, payload: bytes | str, *, qos: int = 0, retain: bool = False, packet_id: int | None = None) -> bytes:
    body = _mqtt_str_bytes(topic)
    if qos > 0:
        body += struct.pack("!H", packet_id or 1)
    body += payload.encode("utf-8") if isinstance(payload, str) else payload
    first = 0x30 | ((qos & 0x03) << 1) | (1 if retain else 0)
    return _mqtt_packet(first, body)


def build_mqtt_pingreq() -> bytes:
    return _mqtt_packet(0xC0, b"")


def build_mqtt_pingresp() -> bytes:
    return _mqtt_packet(0xD0, b"")


def build_mqtt_disconnect() -> bytes:
    return _mqtt_packet(0xE0, b"")


# ---------------------------------------------------------------------------
# generic detection used by the analyzer
# ---------------------------------------------------------------------------
def detect_client_protocol(data: bytes) -> str | None:
    """Identify an application protocol from the first bytes sent by the client."""
    if not data:
        return None
    if looks_like_http_request(data):
        return "HTTP"
    if looks_like_tls(data):
        return "TLS"
    if looks_like_smb(data):
        return "SMB"
    if looks_like_modbus(data):
        return "Modbus"
    if looks_like_mqtt(data):
        return "MQTT"
    if looks_like_ssh(data):
        return "SSH"
    if looks_like_dns(data):
        return "DNS"
    if looks_like_ftp_client(data):
        return "FTP"
    if looks_like_smtp_client(data):
        return "SMTP"
    return None


def detect_peer_protocol(data: bytes) -> str | None:
    """Identify an application protocol from server-first bytes (banners, responses)."""
    if not data:
        return None
    if looks_like_http_response(data):
        return "HTTP"
    if looks_like_tls(data):
        return "TLS"
    if looks_like_smb(data):
        return "SMB"
    if looks_like_ssh(data):
        return "SSH"
    if looks_like_ftp_server(data):
        return "FTP"
    if looks_like_smtp_server(data):
        return "SMTP"
    if looks_like_dns(data):
        return "DNS"
    return None
