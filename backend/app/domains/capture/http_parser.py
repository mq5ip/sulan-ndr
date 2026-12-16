"""Minimal HTTP/1.x request/response parsing, multipart decoding and message builders."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

_METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT", "TRACE")
_REASONS = {
    100: "Continue", 101: "Switching Protocols", 200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
    206: "Partial Content", 301: "Moved Permanently", 302: "Found", 303: "See Other", 304: "Not Modified",
    307: "Temporary Redirect", 308: "Permanent Redirect", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden",
    404: "Not Found", 405: "Method Not Allowed", 408: "Request Timeout", 413: "Payload Too Large", 414: "URI Too Long",
    429: "Too Many Requests", 500: "Internal Server Error", 501: "Not Implemented", 502: "Bad Gateway",
    503: "Service Unavailable", 504: "Gateway Timeout",
}


@dataclass(slots=True)
class HttpMessage:
    is_request: bool
    method: str | None = None
    uri: str | None = None
    version: str = "HTTP/1.1"
    status_code: int | None = None
    reason: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    header_items: list[tuple[str, str]] = field(default_factory=list)
    body: bytes = b""

    def header(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name.lower(), default)


@dataclass(slots=True)
class MultipartPart:
    name: str | None
    filename: str | None
    content_type: str | None
    data: bytes


def _header_end(buf: bytes, start: int) -> tuple[int, int]:
    i = buf.find(b"\r\n\r\n", start)
    if i >= 0:
        return i, 4
    i = buf.find(b"\n\n", start)
    if i >= 0:
        return i, 2
    return -1, 0


def _parse_header_lines(lines: list[str]) -> tuple[dict[str, str], list[tuple[str, str]]]:
    headers: dict[str, str] = {}
    items: list[tuple[str, str]] = []
    for raw in lines:
        if not raw:
            continue
        if raw[0] in " \t" and items:
            name, value = items[-1]
            items[-1] = (name, value + " " + raw.strip())
            continue
        if ":" not in raw:
            continue
        name, _, value = raw.partition(":")
        name = name.strip()
        value = value.strip()
        if not name:
            continue
        items.append((name, value))
    for name, value in items:
        key = name.lower()
        if key in headers:
            headers[key] = headers[key] + ", " + value
        else:
            headers[key] = value
    return headers, items


def _read_chunked(buf: bytes, pos: int) -> tuple[bytes, int] | None:
    body = bytearray()
    n = len(buf)
    while True:
        le = buf.find(b"\r\n", pos)
        if le < 0:
            return None
        size_line = buf[pos:le].split(b";", 1)[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            return None
        pos = le + 2
        if size == 0:
            # consume trailers up to the terminating blank line
            for _ in range(64):
                le = buf.find(b"\r\n", pos)
                if le < 0:
                    return None
                if le == pos:
                    return bytes(body), le + 2
                pos = le + 2
            return bytes(body), pos
        if size < 0 or size > 64 * 1024 * 1024:
            return None
        if pos + size + 2 > n:
            return None
        body += buf[pos : pos + size]
        pos += size
        if buf[pos : pos + 2] == b"\r\n":
            pos += 2
        elif buf[pos : pos + 1] == b"\n":
            pos += 1
        else:
            return None


def looks_like_http_request(data: bytes) -> bool:
    if not data:
        return False
    line_end = data.find(b"\n", 0, 4096)
    if line_end < 0:
        return False
    line = data[:line_end].rstrip(b"\r").decode("latin-1", errors="replace")
    parts = line.split(" ")
    if len(parts) != 3:
        return False
    method, target, version = parts
    return method in _METHODS and target.startswith(("/", "*", "http://", "https://")) and version.startswith("HTTP/1.")


def looks_like_http_response(data: bytes) -> bool:
    if not data or not data.startswith(b"HTTP/1."):
        return False
    line_end = data.find(b"\n", 0, 4096)
    if line_end < 0:
        return False
    line = data[:line_end].rstrip(b"\r").decode("latin-1", errors="replace")
    parts = line.split(" ", 2)
    return len(parts) >= 2 and parts[1].isdigit() and len(parts[1]) == 3


def _decode_head(head: bytes) -> list[str]:
    text = head.decode("latin-1", errors="replace")
    return text.replace("\r\n", "\n").split("\n")


def _parse_one(buf: bytes, pos: int, *, expect: bool | None, head_method: str | None) -> tuple[HttpMessage, int] | None:
    """Parse a single HTTP message starting at pos. Returns (message, next_pos) or None."""
    idx, sep = _header_end(buf, pos)
    if idx < 0:
        return None
    lines = _decode_head(buf[pos:idx])
    if not lines:
        return None
    start = lines[0]
    headers, items = _parse_header_lines(lines[1:])
    is_request: bool
    msg: HttpMessage
    if start.startswith("HTTP/"):
        parts = start.split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            return None
        is_request = False
        msg = HttpMessage(
            is_request=False,
            version=parts[0],
            status_code=int(parts[1]),
            reason=parts[2] if len(parts) > 2 else "",
            headers=headers,
            header_items=items,
        )
    else:
        parts = start.split(" ")
        if len(parts) != 3 or parts[0] not in _METHODS or not parts[2].startswith("HTTP/"):
            return None
        is_request = True
        msg = HttpMessage(is_request=True, method=parts[0], uri=parts[1], version=parts[2], headers=headers, header_items=items)
    if expect is not None and is_request != expect:
        return None
    body_start = idx + sep
    te = (msg.headers.get("transfer-encoding") or "").lower()
    cl_raw = msg.headers.get("content-length")
    body = b""
    new_pos = body_start
    no_body = False
    if is_request:
        no_body = False
    else:
        if (msg.status_code is not None and (msg.status_code < 200 or msg.status_code in (204, 304))) or head_method == "HEAD":
            no_body = True
    if no_body:
        new_pos = body_start
    elif "chunked" in te:
        res = _read_chunked(buf, body_start)
        if res is None:
            return None
        body, new_pos = res
    elif cl_raw is not None:
        try:
            cl = int(cl_raw.split(",")[0].strip())
        except ValueError:
            return None
        if cl < 0 or cl > 64 * 1024 * 1024:
            return None
        if body_start + cl > len(buf):
            return None
        body = buf[body_start : body_start + cl]
        new_pos = body_start + cl
    else:
        if is_request:
            body = b""
            new_pos = body_start
        elif body_start < len(buf) and (msg.headers.get("content-type") or msg.headers.get("content-length")):
            body = buf[body_start:]
            new_pos = len(buf)
    msg.body = body
    return msg, new_pos


def parse_http_messages(data: bytes, *, max_messages: int = 24, max_body_bytes: int = 8 * 1024 * 1024) -> list[HttpMessage]:
    """Parse consecutive HTTP/1.x messages from a reassembled stream."""
    messages: list[HttpMessage] = []
    if not data:
        return messages
    pos = 0
    expect: bool | None = None
    head_method: str | None = None
    head = data[:4096]
    if looks_like_http_response(head):
        expect = False
    elif looks_like_http_request(head):
        expect = True
    else:
        return messages
    for _ in range(max_messages):
        res = _parse_one(data, pos, expect=expect, head_method=head_method)
        if res is None:
            break
        msg, new_pos = res
        if len(msg.body) > max_body_bytes:
            msg.body = msg.body[:max_body_bytes]
        if msg.is_request:
            head_method = msg.method
        messages.append(msg)
        if new_pos <= pos:
            break
        pos = new_pos
        while pos < len(data) and data[pos : pos + 1] in (b"\r", b"\n"):
            pos += 1
        if pos >= len(data):
            break
    return messages


def _param(value: str, key: str) -> str | None:
    m = re.search(r'(?:^|;)\s*' + re.escape(key) + r'\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))', value, flags=re.I)
    if not m:
        return None
    if m.group(1) is not None:
        return m.group(1).replace('\\"', '"')
    return m.group(2).strip().strip('"')


def filename_from_disposition(value: str | None) -> str | None:
    if not value:
        return None
    star = _param(value, "filename*")
    if star:
        # RFC 5987: charset'lang'percent-encoded
        parts = star.split("'", 2)
        raw = parts[2] if len(parts) == 3 else star
        try:
            from urllib.parse import unquote

            return unquote(raw)
        except Exception:  # noqa: BLE001
            return raw
    return _param(value, "filename")


def parse_multipart(body: bytes, content_type: str | None) -> list[MultipartPart]:
    if not body or not content_type:
        return []
    if "multipart/" not in content_type.lower():
        return []
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type, flags=re.I)
    if not m:
        return []
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delimiter = b"--" + boundary
    parts: list[MultipartPart] = []
    chunks = body.split(delimiter)
    for chunk in chunks[1:]:
        if chunk.startswith(b"--"):
            break
        if chunk.startswith(b"\r\n"):
            chunk = chunk[2:]
        elif chunk.startswith(b"\n"):
            chunk = chunk[1:]
        if chunk.endswith(b"\r\n"):
            chunk = chunk[:-2]
        elif chunk.endswith(b"\n"):
            chunk = chunk[:-1]
        idx, sep = _header_end(chunk, 0)
        if idx < 0:
            continue
        head_lines = _decode_head(chunk[:idx])
        headers, _items = _parse_header_lines(head_lines[1:] if head_lines and head_lines[0] == "" else head_lines)
        data = chunk[idx + sep :]
        if len(parts) >= 64:
            break
        parts.append(
            MultipartPart(
                name=_param(headers.get("content-disposition", ""), "name"),
                filename=filename_from_disposition(headers.get("content-disposition")),
                content_type=headers.get("content-type"),
                data=data,
            )
        )
    return parts


def build_http_request(
    method: str = "GET",
    path: str = "/",
    *,
    host: str = "example.com",
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
) -> bytes:
    hdrs: list[tuple[str, str]] = [("Host", host)]
    has_cl = False
    has_conn = False
    for k, v in (headers or {}).items():
        lk = k.lower()
        if lk == "host":
            hdrs[0] = (k, v)
            continue
        if lk == "content-length":
            has_cl = True
        if lk == "connection":
            has_conn = True
        hdrs.append((k, v))
    if body and not has_cl:
        hdrs.append(("Content-Length", str(len(body))))
    if not has_conn:
        hdrs.append(("Connection", "close"))
    lines = [f"{method} {path} {version}"] + [f"{k}: {v}" for k, v in hdrs]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def build_http_response(
    *,
    status: int = 200,
    reason: str | None = None,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    version: str = "HTTP/1.1",
) -> bytes:
    reason = reason if reason is not None else _REASONS.get(status, "OK")
    hdrs: list[tuple[str, str]] = []
    has_cl = False
    has_conn = False
    for k, v in (headers or {}).items():
        lk = k.lower()
        if lk == "content-length":
            has_cl = True
        if lk == "connection":
            has_conn = True
        hdrs.append((k, v))
    if body and not has_cl:
        hdrs.append(("Content-Length", str(len(body))))
    if not has_conn:
        hdrs.append(("Connection", "close"))
    lines = [f"{version} {status} {reason}"] + [f"{k}: {v}" for k, v in hdrs]
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1") + body


def build_multipart(
    fields: list[tuple[str, str]] | None = None,
    files: list[tuple[str, str, str, bytes]] | None = None,
    *,
    boundary: str = "----SulanNDRBoundary7MA4YWxkTrZu0gW",
) -> tuple[str, bytes]:
    """Build a multipart/form-data body. files: (field_name, filename, content_type, data)."""
    out = bytearray()
    for name, value in fields or []:
        out += f"--{boundary}\r\n".encode()
        out += f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
        out += value.encode("utf-8") + b"\r\n"
    for name, filename, ctype, data in files or []:
        out += f"--{boundary}\r\n".encode()
        out += f'Content-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'.encode()
        out += f"Content-Type: {ctype}\r\n\r\n".encode()
        out += data + b"\r\n"
    out += f"--{boundary}--\r\n".encode()
    return f"multipart/form-data; boundary={boundary}", bytes(out)
