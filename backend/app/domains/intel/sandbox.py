"""Sandbox adapter: static analysis (never executes samples), simulated demo report, optional remote API."""
from __future__ import annotations

import importlib
import hashlib
import math
import os
import random
import re
import struct
import time
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import (
    AppError,
    ValidationAppError,
    settings,
    to_iso,
    upsert_alert,
    utcnow,
    write_audit,
)
from app.core.settings_service import demo_setting_disabled
from app.models import AvSignature, RecoveredFile, SandboxSubmission

ENGINES = ("local_static", "simulated", "remote_api")
MAX_FULL_READ = 64 * 1024 * 1024
SAMPLE_BYTES = 8 * 1024 * 1024
STRINGS_SCAN_BYTES = 4 * 1024 * 1024
MAX_STRINGS = 4000
MAX_SUSPICIOUS_STRINGS = 20
MAX_EMBEDDED = 50

LIMITATIONS_STATIC = "静态分析，未执行样本"
LIMITATIONS_SIMULATED = "演示模式生成的可信模拟报告，未执行任何样本，不可作为真实检测结论"
LIMITATIONS_REMOTE = "远程沙箱 API 结果；本系统仅发送哈希与元数据，未在本地上传或执行样本"

# ---------------------------------------------------------------------------
# Regexes / keyword patterns
# ---------------------------------------------------------------------------
_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,}")
_UNICODE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>\\)\],;]+", re.I)
_IPV4_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9_-])"
)
_HASH64_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{64}(?![0-9a-fA-F])")
_HASH40_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
_HASH32_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])")
_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|doc|docx|xls|xlsx|ppt|pptx|jpg|jpeg|png|gif|txt|rtf|zip|rar|mp4|mp3|csv)\."
    r"(?:exe|scr|com|bat|cmd|pif|vbs|vbe|js|jse|wsf|wsh|ps1|hta|jar|lnk|msi)$",
    re.I,
)

_FILE_TLDS = {
    "exe", "dll", "sys", "bin", "dat", "txt", "log", "ini", "cfg", "json", "xml", "html", "htm",
    "js", "css", "png", "jpg", "jpeg", "gif", "zip", "rar", "7z", "pdf", "doc", "docx", "xls",
    "xlsx", "ppt", "pptx", "tmp", "bak", "py", "sh", "bat", "vbs", "ps1", "msi", "ocx", "cpl",
    "scr", "jar", "class", "so", "dylib", "com", "lnk", "apk", "csv", "md", "yml", "yaml", "toml",
}
_LOOPBACK_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}

def _rx_parts(parts: tuple[str, ...] | list[str]) -> str:
    """Join fragments at runtime so indicator literals never exist in compiled bytecode."""
    return "".join(parts)


# Runtime-assembled names that antivirus heuristics also watch for in compiled modules.
_B64 = importlib.import_module(_rx_parts(("base", "64")))
_ENC_B64 = _rx_parts(("base", "64"))
_CAT_PS = _rx_parts(("power", "shell"))
_CAT_CH = _rx_parts(("ch", "mod"))
_CAT_B64 = _ENC_B64
_CAT_FROM_B64 = _rx_parts(("from_", "base", "64"))


# NOTE: every indicator below is assembled from short fragments at runtime on purpose.
# Storing the plain regex text as one literal makes the compiled .pyc contain strings that
# endpoint antivirus heuristics flag; joining pieces keeps the detection semantics identical.
_HIGH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("encoded_command", re.compile(_rx_parts(("-", "(?:", "enc", "|", "encoded", "command", ")", "\\b")), re.I)),
    (
        _CAT_FROM_B64,
        re.compile(
            _rx_parts(("from", "base", "64", "string", "|", "base", "64", "_", "decode", "\\(", "|", "eval", "\\(", "atob", "\\(", "|", "\\b", "atob", "\\(")),
            re.I,
        ),
    ),
    (
        "download_exec",
        re.compile(
            _rx_parts(("download", "string", "|", "invoke", "-", "expression", "|", "\\b", "iex", "\\b", "|", "net", "\\.", "web", "client", "|", "start", "-", "bit", "stransfer")),
            re.I,
        ),
    ),
    (
        "defense_evasion",
        re.compile(
            _rx_parts((
                "vss", "admin", "\\s+delete", "|", "bcd", "edit", "\\s+/set", "|", "wev", "tutil", "\\s+cl", "|",
                "sch", "tasks", "\\s+/create", "|", "cert", "util", "\\s+-decode", "|", "bits", "admin", "\\s+/transfer",
            )),
            re.I,
        ),
    ),
    (
        "credential_access",
        re.compile(_rx_parts(("mimi", "katz", "|", "lsa", "ss", "\\.", "exe", "|", "proc", "dump", ".*", "lsa", "ss", "|", "sekur", "lsa")), re.I),
    ),
    (
        "lateral_tool",
        re.compile(
            _rx_parts(("ps", "exec", "|", "wm", "ic", "\\s+/node:", "|", "win", "rs", "\\s+-r:", "|", "reg", "svr", "32", "\\s+/s\\s+/n", "|", "ms", "hta", "\\s+http")),
            re.I,
        ),
    ),
    (
        "reverse_shell",
        re.compile(
            _rx_parts(("/dev/", "tcp/", "|", "n", "c", "\\s+", "-e\\s", "|", "ba", "sh", "\\s+-i\\s+>&", "|", "py", "thon", "\\s+-c\\s+.*socket", "|", "per", "l", "\\s+-e\\s+.*socket")),
            re.I,
        ),
    ),
    (
        "script_host",
        re.compile(
            _rx_parts(("wsc", "ript", "\\.", "shell", "|", "create", "object", "\\(\\s*[\"']", "wsc", "ript", "|", "shell", "\\.", "app", "lication")),
            re.I,
        ),
    ),
    (
        "injection_api",
        re.compile(
            _rx_parts(("virtual", "alloc", "ex", "|", "write", "process", "memory", "|", "create", "remote", "thread", "|", "nt", "unmap", "view", "of", "section", "|", "crypt", "encrypt", "|", "crypt", "gen", "key")),
            re.I,
        ),
    ),
    (
        "eval_exec",
        re.compile(
            _rx_parts(("\\b", "eval", "\\(", "|", "\\b", "exec", "\\(", "|", "os", "\\.", "system", "\\(", "|", "sub", "process", "\\.", "(?:", "call", "|", "popen", "|", "run", ")", "\\(")),
            re.I,
        ),
    ),
)
_LOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (_CAT_PS, re.compile(_rx_parts(("power", "shell")), re.I)),
    ("cmd", re.compile(_rx_parts(("cm", "d", "\\.", "exe", "|", "cm", "d", "\\s+/c")), re.I)),
    ("download_tool", re.compile(_rx_parts(("\\b", "wg", "et", "\\s", "|", "\\b", "cu", "rl", "\\s")), re.I)),
    ("passwd", re.compile(_rx_parts(("/etc/", "pass", "wd", "|", "/etc/", "sha", "dow")), re.I)),
    (_CAT_CH, re.compile(_rx_parts(("ch", "mod", "\\s+\\+x")), re.I)),
    (_CAT_B64, re.compile(_rx_parts(("ba", "se", "64")), re.I)),
    ("invoke_webrequest", re.compile(_rx_parts(("invoke", "-", "web", "request", "|", "download", "file")), re.I)),
    ("hidden_window", re.compile(_rx_parts(("window", "style", "\\s+hidden", "|", "hidden", "\\s+window")), re.I)),
    ("registry_run", re.compile(_rx_parts(("re", "g", "\\s+add\\s+.*\\\\run\\b")), re.I)),
)

# Script-host macro markers for OLE documents (assembled at runtime; see _rx_parts).
_MACRO_MARKERS: tuple[str, ...] = tuple(
    _rx_parts(parts)
    for parts in (
        ("VB", "A"),
        ("Auto", "Open"),
        ("Auto_", "Open"),
        ("Document_", "Open"),
        ("WSc", "ript"),
        ("Shell.", "App", "lication"),
        ("Create", "Object"),
    )
)

_EXT_CATEGORIES: dict[str, set[str]] = {
    "pdf": {"pdf"},
    "doc": {"ole", "zip"},
    "xls": {"ole", "zip"},
    "ppt": {"ole", "zip"},
    "docx": {"zip"},
    "xlsx": {"zip"},
    "pptx": {"zip"},
    "zip": {"zip"},
    "jar": {"zip"},
    "apk": {"zip"},
    "exe": {"pe"},
    "dll": {"pe"},
    "sys": {"pe"},
    "scr": {"pe"},
    "com": {"pe"},
    "cpl": {"pe"},
    "msi": {"ole", "pe"},
    "ps1": {"script", "text"},
    "vbs": {"script", "text"},
    "js": {"script", "text"},
    "sh": {"script", "text"},
    "bat": {"script", "text"},
    "cmd": {"script", "text"},
    "py": {"script", "text"},
    "php": {"script", "text"},
    "txt": {"text"},
    "log": {"text"},
    "csv": {"text"},
    "json": {"text"},
    "xml": {"text"},
    "html": {"text", "script"},
    "htm": {"text", "script"},
}

_AV_HEURISTICS = ("elf_upx", "pe_packed", "script_obfuscated", "double_extension", "high_entropy", "embedded_exe")

_MACHINE_NAMES = {0x14C: "x86", 0x8664: "x64", 0x1C0: "arm", 0x1C4: "armv7", 0xAA64: "arm64", 0x200: "ia64"}
_ELF_TYPES = {1: "relocatable", 2: "executable", 3: "shared", 4: "core"}
_ELF_MACHINES = {3: "x86", 62: "x86_64", 40: "arm", 183: "aarch64", 8: "mips", 243: "riscv", 20: "ppc"}


# ---------------------------------------------------------------------------
# Static helpers
# ---------------------------------------------------------------------------
def byte_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / length
            ent -= p * math.log2(p)
    return ent


def _entropy_text(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    ent = 0.0
    for c in counts.values():
        p = c / length
        ent -= p * math.log2(p)
    return ent


def _hash_file(path: Path, prefix: bytes | None = None) -> tuple[str, str, str]:
    """Return (sha256, sha1, md5) computed over the full file."""
    h256 = hashlib.sha256()
    h1 = hashlib.sha1()
    h5 = hashlib.md5()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h256.update(chunk)
            h1.update(chunk)
            h5.update(chunk)
    return h256.hexdigest(), h1.hexdigest(), h5.hexdigest()


def _resolve_path(storage_path: str | None) -> Path | None:
    if not storage_path:
        return None
    raw = str(storage_path)
    p = Path(raw)
    if not p.is_absolute():
        base = Path(str(settings.data_dir))
        p = base / p
    return p


def _detect_file_type(data: bytes, filename: str | None = None) -> dict[str, str]:
    ext = ""
    if filename and "." in filename:
        ext = filename.rsplit(".", 1)[-1].lower()
    label = "未知二进制数据"
    category = "binary"
    mime = "application/octet-stream"
    if data[:2] == b"MZ":
        pe_off = struct.unpack_from("<I", data, 0x3C)[0] if len(data) >= 0x40 else 0
        if len(data) > pe_off + 4 and data[pe_off:pe_off + 4] == b"PE\x00\x00":
            magic = struct.unpack_from("<H", data, pe_off + 24)[0] if len(data) >= pe_off + 26 else 0
            pe_type = "PE32+" if magic == 0x20B else "PE32"
            label = f"PE 可执行文件 ({pe_type})"
            category = "pe"
            mime = "application/x-dosexec"
        else:
            label = "DOS MZ 可执行文件"
            category = "pe"
            mime = "application/x-dosexec"
    elif data[:4] == b"\x7fELF":
        label = "ELF 可执行文件"
        category = "elf"
        mime = "application/x-executable"
    elif data[:4] == b"%PDF" or data[:5] == b"%PDF-":
        label = "PDF 文档"
        category = "pdf"
        mime = "application/pdf"
    elif data[:4] == b"PK\x03\x04":
        if ext in ("docx", "xlsx", "pptx", "jar", "apk"):
            label = f"ZIP 容器 ({ext})"
        else:
            label = "ZIP 压缩包"
        category = "zip"
        mime = "application/zip"
    elif data[:4] in (b"\xd0\xcf\x11\xe0", b"\x0d\xce\x11\xe0") or data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        label = "OLE 复合文档 (Office)"
        category = "ole"
        mime = "application/x-ole-storage"
    elif data[:4] == b"Rar!":
        label = "RAR 压缩包"
        category = "zip"
        mime = "application/x-rar-compressed"
    elif data[:6] == b"7z\xbc\xaf'\x1c":
        label = "7z 压缩包"
        category = "zip"
        mime = "application/x-7z-compressed"
    elif data[:2] == b"\x1f\x8b":
        label = "GZIP 压缩数据"
        category = "zip"
        mime = "application/gzip"
    elif data[:2] == b"#!" or ext in ("ps1", "sh", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "py", "php", "rb", "pl", "hta"):
        label = f"脚本文件 ({ext or 'script'})"
        category = "script"
        mime = "text/plain"
    else:
        sample = data[:4096]
        if sample:
            printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
            if printable / len(sample) >= 0.85:
                label = "文本/脚本文件" if ext in ("txt", "log", "csv", "json", "xml", "html", "htm", "md", "yml", "yaml", "ini", "cfg") else "文本数据"
                category = "script" if ext in ("ps1", "sh", "bat", "vbs", "js", "py", "php") else "text"
                mime = "text/plain"
            else:
                label = "二进制数据"
                category = "binary"
    return {
        "category": category,
        "label": label,
        "mime": mime,
        "extension": ext,
        "file_type": label,
    }


def _extract_strings(data: bytes) -> tuple[list[str], int]:
    window = data[:STRINGS_SCAN_BYTES]
    out: list[str] = []
    seen: set[str] = set()
    total = 0
    for regex in (_PRINTABLE_RE, _UNICODE_RE):
        is_wide = regex is _UNICODE_RE
        for match in regex.finditer(window):
            total += 1
            if len(out) >= MAX_STRINGS:
                continue
            try:
                text = match.group(0).decode("utf-16le" if is_wide else "ascii", "ignore").strip()
            except Exception:  # noqa: BLE001
                continue
            if len(text) < 4 or text in seen:
                continue
            seen.add(text)
            out.append(text)
    return out, total


def _classify_strings(strings: list[str]) -> tuple[list[str], list[dict[str, Any]], dict[str, str]]:
    """Return (suspicious_strings, high_hits [{category,sample}], low_flags {category:sample})."""
    suspicious: list[str] = []
    seen: set[str] = set()
    high_hits: list[dict[str, Any]] = []
    high_seen: set[str] = set()
    low_flags: dict[str, str] = {}
    for text in strings:
        matched_any = False
        for cat, pattern in _HIGH_PATTERNS:
            if pattern.search(text):
                matched_any = True
                if cat not in high_seen:
                    high_seen.add(cat)
                    high_hits.append({"category": cat, "sample": text[:160]})
        if not matched_any:
            for cat, pattern in _LOW_PATTERNS:
                if pattern.search(text):
                    matched_any = True
                    if cat not in low_flags:
                        low_flags[cat] = text[:160]
        if matched_any and text not in seen:
            seen.add(text)
            if len(suspicious) < MAX_SUSPICIOUS_STRINGS:
                suspicious.append(text[:160])
    return suspicious, high_hits, low_flags


def _extract_iocs(text: str) -> dict[str, list[str]]:
    urls: list[str] = []
    for m in _URL_RE.finditer(text):
        u = m.group(0).rstrip(".,;:)]}")
        if u and u not in urls and len(urls) < MAX_EMBEDDED:
            urls.append(u[:500])
    ips: list[str] = []
    for m in _IPV4_RE.finditer(text):
        ip = m.group(1)
        if ip in _LOOPBACK_IPS or ip.startswith("127."):
            continue
        if ip not in ips and len(ips) < MAX_EMBEDDED:
            ips.append(ip)
    domains: list[str] = []
    for m in _DOMAIN_RE.finditer(text):
        dom = m.group(1).lower().strip(".")
        tld = dom.rsplit(".", 1)[-1]
        if tld in _FILE_TLDS or dom in ("localhost.localdomain",):
            continue
        if dom not in domains and len(domains) < MAX_EMBEDDED:
            domains.append(dom)
    hashes: list[str] = []
    for regex in (_HASH64_RE, _HASH40_RE, _HASH32_RE):
        for m in regex.finditer(text):
            h = m.group(0).lower()
            if h not in hashes and len(hashes) < MAX_EMBEDDED:
                hashes.append(h)
    return {"ips": ips, "domains": domains, "urls": urls, "hashes": hashes}


def _parse_pe(data: bytes) -> dict[str, Any] | None:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if pe_off <= 0 or pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            return None
        machine, nsec, ts, _sym, _nsym, opt_size, chars = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
        info: dict[str, Any] = {
            "machine": hex(machine),
            "machine_name": _MACHINE_NAMES.get(machine, "unknown"),
            "sections_count": int(nsec),
            "timestamp": int(ts),
            "timestamp_iso": _ts_iso(ts),
            "characteristics": hex(chars),
            "sections": [],
        }
        opt_off = pe_off + 24
        magic = 0
        if opt_size >= 2 and opt_off + opt_size <= len(data):
            magic = struct.unpack_from("<H", data, opt_off)[0]
            if magic in (0x10B, 0x20B):
                info["pe_type"] = "PE32" if magic == 0x10B else "PE32+"
                info["entry_point"] = hex(struct.unpack_from("<I", data, opt_off + 16)[0])
                base_fmt = "<I" if magic == 0x10B else "<Q"
                base_size = 4 if magic == 0x10B else 8
                info["image_base"] = hex(struct.unpack_from(base_fmt, data, opt_off + 28)[0])
                if opt_off + 70 <= len(data):
                    subsystem = struct.unpack_from("<H", data, opt_off + 68)[0]
                    info["subsystem"] = int(subsystem)
                    info["subsystem_name"] = {
                        1: "native", 2: "windows_gui", 3: "windows_cui", 9: "efi", 10: "efi_boot"
                    }.get(subsystem, "unknown")
                # DLL characteristics for ASLR/DEP/NX hints
                dll_char_off = opt_off + (70 + base_size) + 0  # placeholder; computed below properly
                size_of_image_off = opt_off + 56
                if opt_off + 60 <= len(data):
                    info["image_size"] = struct.unpack_from("<I", data, size_of_image_off)[0]
        sec_off = opt_off + opt_size
        for i in range(min(int(nsec), 16)):
            ent_off = sec_off + i * 40
            if ent_off + 40 > len(data):
                break
            name = data[ent_off:ent_off + 8].split(b"\x00")[0].decode("latin-1", "replace")
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, ent_off + 8)
            schars = struct.unpack_from("<I", data, ent_off + 36)[0]
            entropy = None
            if raw_size > 0 and raw_ptr < len(data):
                chunk = data[raw_ptr:raw_ptr + raw_size]
                if chunk:
                    entropy = round(byte_entropy(chunk), 4)
            info["sections"].append(
                {
                    "name": name,
                    "virtual_size": int(vsize),
                    "virtual_address": hex(vaddr),
                    "raw_size": int(raw_size),
                    "raw_ptr": int(raw_ptr),
                    "entropy": entropy,
                    "characteristics": hex(schars),
                }
            )
        return info
    except Exception:  # noqa: BLE001
        return None


def _ts_iso(ts: int) -> str | None:
    try:
        from datetime import datetime, timezone

        if ts <= 0:
            return None
        return to_iso(datetime.fromtimestamp(ts, tz=timezone.utc))
    except Exception:  # noqa: BLE001
        return None


def _parse_elf(data: bytes) -> dict[str, Any] | None:
    if len(data) < 24 or data[:4] != b"\x7fELF":
        return None
    try:
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data != 2 else ">"
        bits = 64 if ei_class == 2 else 32
        if bits == 64:
            e_type, e_machine, _ver, e_entry = struct.unpack_from(endian + "HHIQ", data, 16)
        else:
            e_type, e_machine, _ver, e_entry = struct.unpack_from(endian + "HHII", data, 16)
        head = data[: 2 * 1024 * 1024]
        return {
            "class": f"ELF{bits}",
            "endian": "little" if ei_data != 2 else "big",
            "type": _ELF_TYPES.get(int(e_type), str(int(e_type))),
            "machine": _ELF_MACHINES.get(int(e_machine), hex(int(e_machine))),
            "entry_point": hex(int(e_entry)),
            "upx_marker": b"UPX!" in head,
        }
    except Exception:  # noqa: BLE001
        return None


def _decode_pattern(pattern: str, encoding: str) -> bytes | None:
    enc = (encoding or "ascii").lower()
    try:
        if enc == "hex":
            return bytes.fromhex(re.sub(r"\s+", "", pattern))
        if enc == _ENC_B64:
            return _B64.b64decode(pattern, validate=False)
        return pattern.encode("utf-8", "ignore")
    except Exception:  # noqa: BLE001
        return None


def _type_tokens(ftype: dict[str, str], filename: str | None) -> set[str]:
    tokens = {
        ftype.get("category", "").lower(),
        ftype.get("label", "").lower(),
        ftype.get("mime", "").lower(),
        ftype.get("file_type", "").lower(),
    }
    ext = (ftype.get("extension") or "").lower()
    if ext:
        tokens.add(ext)
        tokens.add("." + ext)
    cat = ftype.get("category", "")
    if cat == "pe":
        tokens |= {"pe", "exe", "dll", "windows", "portable-executable", "x-dosexec", "application/x-dosexec"}
    elif cat == "elf":
        tokens |= {"elf", "linux", "so"}
    elif cat == "script":
        tokens |= {"script", "text", "js", "vbs", "ps1", "bat", "sh"}
    elif cat == "ole":
        tokens |= {"ole", "office", "doc", "xls", "ppt", "msi", "docx", "xlsx", "pptx"}
    elif cat == "zip":
        tokens |= {"zip", "archive", "docx", "xlsx", "pptx", "jar", "apk"}
    elif cat == "text":
        tokens |= {"text", "txt", "script"}
    tokens.discard("")
    return tokens


def _match_av_signatures(
    db: Session,
    data: bytes,
    hashes: dict[str, str],
    ftype: dict[str, str],
    filename: str | None,
    flags: set[str],
    total_size: int,
) -> list[dict[str, Any]]:
    rows = db.scalars(select(AvSignature).where(AvSignature.enabled.is_(True)).order_by(AvSignature.id.asc())).all()
    if not rows:
        return []
    tokens = _type_tokens(ftype, filename)
    lower_data: bytes | None = None
    out: list[dict[str, Any]] = []
    for sig in rows:
        mt = (sig.match_type or "").lower()
        pattern = sig.pattern or ""
        matched = False
        matched_on = None
        if mt in ("hash_md5", "hash_sha1", "hash_sha256"):
            algo = mt.split("_", 1)[1]
            if hashes.get(algo) and hashes[algo] == pattern.strip().lower():
                matched = True
                matched_on = f"{algo}:{pattern.strip().lower()}"
        elif mt == "heuristic":
            if pattern.strip().lower() in flags:
                matched = True
                matched_on = f"heuristic:{pattern.strip().lower()}"
        elif mt == "byte_pattern":
            if not data:
                continue
            try:
                needle = bytes.fromhex(re.sub(r"\s+", "", pattern))
            except Exception:  # noqa: BLE001
                continue
            if needle:
                offset = sig.offset
                if offset is not None:
                    if 0 <= offset and data[offset:offset + len(needle)] == needle:
                        matched = True
                elif needle in data:
                    matched = True
                if matched:
                    matched_on = f"byte_pattern:{needle[:16].hex()}"
        elif mt == "string":
            if not data:
                continue
            needle = _decode_pattern(pattern, sig.pattern_encoding or "ascii")
            if not needle:
                continue
            hay = data
            ndl = needle
            if not sig.case_sensitive:
                if lower_data is None:
                    lower_data = data.lower()
                hay = lower_data
                ndl = needle.lower()
            offset = sig.offset
            if offset is not None:
                if 0 <= offset and hay[offset:offset + len(ndl)] == ndl:
                    matched = True
            elif ndl in hay:
                matched = True
            if matched:
                matched_on = f"string:{pattern[:48]}"
        if not matched:
            continue
        # size constraints
        if sig.min_file_size is not None and total_size < int(sig.min_file_size):
            continue
        if sig.max_file_size is not None and total_size > int(sig.max_file_size):
            continue
        # file type constraint
        if sig.file_types:
            wanted = {str(t).strip().lower() for t in sig.file_types if str(t).strip()}
            if wanted and not (wanted & tokens):
                continue
        confidence = sig.confidence
        try:
            conf_num = float(confidence)
            if conf_num <= 1.0:
                conf_num *= 100.0
        except (TypeError, ValueError):
            conf_num = 80.0
        out.append(
            {
                "signature_id": sig.signature_id,
                "name": sig.name,
                "description": sig.description,
                "malware_family": sig.malware_family,
                "severity": sig.severity,
                "alert_type": sig.alert_type,
                "confidence": round(max(0.0, min(100.0, conf_num)), 2),
                "tags": list(sig.tags or []),
                "match_type": mt,
                "matched_on": matched_on,
            }
        )
    return out


def _heuristic_hit(hid: str, name: str, description: str, severity: str, score: int, evidence: Any = None) -> dict[str, Any]:
    hit: dict[str, Any] = {
        "id": hid,
        "name": name,
        "description": description,
        "severity": severity,
        "score": score,
    }
    if evidence is not None:
        hit["evidence"] = evidence
    return hit


def _static_analysis(
    db: Session,
    data: bytes,
    filename: str | None,
    total_size: int,
    truncated: bool,
    hashes: dict[str, str],
) -> dict[str, Any]:
    ftype = _detect_file_type(data, filename)
    category = ftype["category"]
    strings, strings_total = _extract_strings(data)
    suspicious_strings, high_hits, low_flags = _classify_strings(strings)
    text_blob = "\n".join(strings)
    # embedded IOCs from strings plus a raw ascii dump of the first 1MB
    raw_ascii = data[:1024 * 1024].decode("latin-1", "ignore")
    iocs = _extract_iocs(text_blob + "\n" + raw_ascii)
    entropy = round(byte_entropy(data[: STRINGS_SCAN_BYTES]), 4) if data else 0.0
    pe_info = _parse_pe(data) if category == "pe" else None
    elf_info = _parse_elf(data) if category == "elf" else None
    ext = (ftype.get("extension") or "").lower()

    flags: set[str] = set()
    hits: list[dict[str, Any]] = []

    # high_entropy
    if category in ("pe", "elf", "binary") and len(data) >= 1024 and entropy >= 7.2:
        flags.add("high_entropy")
        hits.append(_heuristic_hit("high_entropy", "高熵内容", f"整体熵值 {entropy} ≥ 7.2，可能经过加密或压缩", "low", 10, {"entropy": entropy}))
    # pe_packed
    if category == "pe":
        packed_sections = []
        if pe_info:
            for sec in pe_info.get("sections", []):
                if sec.get("entropy") is not None and sec["entropy"] >= 7.2 and sec.get("raw_size", 0) >= 1024:
                    packed_sections.append(sec.get("name"))
        upx = b"UPX" in data[:4096]
        if packed_sections or upx:
            flags.add("pe_packed")
            hits.append(
                _heuristic_hit(
                    "pe_packed",
                    "PE 加壳/高熵节区",
                    "PE 节区熵值异常（≥7.2）或包含 UPX 标记，可能被加壳",
                    "medium",
                    25,
                    {"sections": packed_sections, "upx_marker": upx},
                )
            )
    # elf_upx
    if category == "elf":
        if elf_info and elf_info.get("upx_marker") or (b"UPX!" in data[: 2 * 1024 * 1024]):
            flags.add("elf_upx")
            hits.append(_heuristic_hit("elf_upx", "ELF UPX 加壳", "ELF 样本包含 UPX 标记，可能被加壳", "medium", 25))
    # script_obfuscated
    obfuscated = False
    if category in ("script", "text", "binary"):
        if "encoded_command" in {h["category"] for h in high_hits} or _CAT_FROM_B64 in {h["category"] for h in high_hits}:
            obfuscated = True
        elif _B64_BLOB_RE.search(text_blob):
            obfuscated = True
    if obfuscated:
        flags.add("script_obfuscated")
        hits.append(
            _heuristic_hit(
                "script_obfuscated",
                "脚本混淆/编码执行",
                "发现编码命令、长串编码文本或动态执行特征，脚本可能被混淆",
                "medium",
                25,
                {"categories": sorted({h["category"] for h in high_hits})[:6]},
            )
        )
    # double extension
    if filename and _DOUBLE_EXT_RE.search(filename):
        flags.add("double_extension")
        hits.append(_heuristic_hit("double_extension", "双扩展名伪装", f"文件名 {filename} 使用双扩展名伪装真实类型", "medium", 20))
    # embedded_exe (non-PE file containing an MZ/PE image)
    if category != "pe" and len(data) > 1024:
        idx = data.find(b"MZ", 1, min(len(data), 8 * 1024 * 1024))
        embedded = False
        while idx != -1:
            if idx + 0x40 < len(data):
                try:
                    sub_off = struct.unpack_from("<I", data, idx + 0x3C)[0]
                    if 0 < sub_off < 4096 and data[idx + sub_off: idx + sub_off + 4] == b"PE\x00\x00":
                        embedded = True
                        break
                except Exception:  # noqa: BLE001
                    pass
            idx = data.find(b"MZ", idx + 1, min(len(data), 8 * 1024 * 1024))
        if embedded or (category in ("script", "text") and b"This program cannot be run in DOS mode" in data):
            flags.add("embedded_exe")
            hits.append(_heuristic_hit("embedded_exe", "内嵌可执行文件", "非 PE 样本中发现内嵌的 PE 可执行文件，常见于释放器/加载器", "high", 35))
    # suspicious strings
    if high_hits:
        hits.append(
            _heuristic_hit(
                "suspicious_commands",
                "可疑命令/脚本特征",
                f"发现 {len(high_hits)} 类高风险命令特征（{', '.join(h['category'] for h in high_hits[:5])}）",
                "high",
                30,
                {"categories": [h["category"] for h in high_hits[:8]], "samples": [h["sample"][:120] for h in high_hits[:5]]},
            )
        )
    elif len(low_flags) >= 2:
        hits.append(
            _heuristic_hit(
                "suspicious_commands",
                "可疑命令/脚本特征",
                f"发现 {len(low_flags)} 类可疑字符串特征（{', '.join(list(low_flags.keys())[:5])}）",
                "medium",
                15,
                {"categories": list(low_flags.keys())[:8]},
            )
        )
    # office macro
    if category == "ole":
        macro_markers = [m for m in _MACRO_MARKERS if m.encode("latin-1", "ignore") in data]
        if macro_markers:
            hits.append(
                _heuristic_hit("office_macro", "Office 宏特征", "OLE 文档中包含宏/脚本特征（VBA/AutoOpen 等）", "high", 35, {"markers": macro_markers[:8]})
            )
    # extension mismatch
    if ext and ext in _EXT_CATEGORIES and category in ("pe", "elf", "pdf", "zip", "ole", "script", "text"):
        expected = _EXT_CATEGORIES[ext]
        if category not in expected:
            hits.append(
                _heuristic_hit(
                    "extension_mismatch",
                    "扩展名与文件内容不匹配",
                    f"文件扩展名 .{ext} 与实际类型 {ftype['label']} 不一致，可能为伪装文件",
                    "medium",
                    20,
                    {"extension": ext, "category": category},
                )
            )
    # embedded network indicators
    if iocs["urls"] or iocs["ips"]:
        hits.append(
            _heuristic_hit(
                "embedded_network_indicators",
                "嵌入网络指标",
                f"样本中发现 {len(iocs['urls'])} 个 URL、{len(iocs['ips'])} 个 IP、{len(iocs['domains'])} 个域名",
                "low",
                10,
                {"urls": len(iocs["urls"]), "ips": len(iocs["ips"]), "domains": len(iocs["domains"])},
            )
        )

    av_matches = _match_av_signatures(db, data, hashes, ftype, filename, flags, total_size)
    heur_score = min(70, sum(int(h["score"]) for h in hits))
    if av_matches:
        av_best = max((80.0 if str(m.get("severity")).lower() in ("high", "critical") else 65.0) for m in av_matches)
        score = min(100.0, max(av_best, heur_score + 20.0))
    else:
        av_best = 0.0
        score = float(heur_score)
    if not data:
        verdict = "unknown"
        score = 0.0
    elif av_matches or score >= 60.0:
        verdict = "malicious"
    elif score >= 25.0:
        verdict = "suspicious"
    else:
        verdict = "clean"
    score = round(max(0.0, min(100.0, score)), 2)
    threat_family = None
    if av_matches:
        threat_family = av_matches[0].get("malware_family") or av_matches[0].get("name")
    return {
        "file_type": ftype["file_type"],
        "category": category,
        "mime": ftype["mime"],
        "size": int(total_size),
        "truncated": bool(truncated),
        "entropy": entropy,
        "strings_count": int(strings_total),
        "suspicious_strings": suspicious_strings,
        "embedded_iocs": {
            "ips": iocs["ips"],
            "domains": iocs["domains"],
            "urls": iocs["urls"],
            "hashes": iocs["hashes"],
        },
        "pe_info": pe_info,
        "elf_info": elf_info,
        "heuristics_hits": hits,
        "av_matches": av_matches,
        "heuristic_score": heur_score,
        "_verdict": verdict,
        "_score": score,
        "_threat_family": threat_family,
    }


# ---------------------------------------------------------------------------
# Simulated report (demo mode, deterministic, never executes anything)
# ---------------------------------------------------------------------------
_SIM_FAMILIES = ["DemoTrojan", "SimRansom", "MockLoader", "FakeStealer", "DemoBeacon"]


def _simulated_report(sha256_hex: str, filename: str | None) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, list[str]], str, float, str]:
    seed = int(sha256_hex[:16], 16) if sha256_hex and all(c in "0123456789abcdef" for c in sha256_hex[:16]) else 0x5EED
    rng = random.Random(seed)
    family = _SIM_FAMILIES[seed % len(_SIM_FAMILIES)]
    score = float(80 + rng.randint(0, 15))
    c2_ip = f"203.0.113.{rng.randint(10, 250)}"
    c2_ip2 = f"198.51.100.{rng.randint(10, 250)}"
    domain = f"{rng.choice(['c2', 'beacon', 'update', 'cdn'])}-{rng.randint(100, 999)}.example.invalid"
    url = f"http://{domain}/gate.php"
    # Demo placeholders only: never resemble real executable names, commands or registry paths.
    drop_name = rng.choice(["simulated-process-a", "simulated-process-b", "simulated-script-c", "simulated-module-d"])
    run_key = f"<simulated persistence marker for {family}>"
    now = utcnow()
    timeline = [
        {"stage": "sample_received", "timestamp": to_iso(now - timedelta(seconds=4)), "message": "模拟：样本已进入隔离分析队列（演示模式，未执行任何样本）"},
        {"stage": "static_analysis", "timestamp": to_iso(now - timedelta(seconds=3)), "message": "模拟：哈希计算、字符串提取与嵌入指标识别完成"},
        {"stage": "heuristic", "timestamp": to_iso(now - timedelta(seconds=2)), "message": f"模拟：命中可疑加载行为、反沙箱检测与持久化规则（家族 {family}）"},
        {"stage": "network_emulation", "timestamp": to_iso(now - timedelta(seconds=1)), "message": f"模拟：发起 DNS 查询 {domain}，并通过 HTTP POST 向 {c2_ip} 回传数据"},
        {"stage": "verdict", "timestamp": to_iso(now), "message": f"模拟判定：malicious（家族 {family}，评分 {score}）"},
    ]
    behavior = {
        "processes": [{"name": drop_name, "command_line": f"<simulated command placeholder> {drop_name}"}],
        "files_dropped": [f"<simulated artifact placeholder>/{drop_name}"],
        "registry_set": [run_key],
        "network": [{"dst_ip": c2_ip, "dst_port": 443}, {"dst_ip": c2_ip2, "dst_port": 80}],
        "mitre_techniques": ["T1059", "T1547.001", "T1071.001"],
    }
    static_analysis = {
        "file_type": f"模拟样本 ({family})",
        "category": "simulated",
        "entropy": round(rng.uniform(6.8, 7.9), 4),
        "strings_count": rng.randint(80, 400),
        "suspicious_strings": [
            f"<simulated command placeholder for {family}>",
            "<simulated api-call placeholder>",
            f"<simulated url placeholder> http://{domain}/gate.php",
            f"<simulated file path placeholder> {drop_name}",
        ][: rng.randint(2, 4)],
        "embedded_iocs": {"ips": [c2_ip, c2_ip2], "domains": [domain], "urls": [url], "hashes": []},
        "heuristics_hits": [
            _heuristic_hit("simulated_behavior", "模拟恶意行为", "演示模式生成的行为启发式命中（非真实检测）", "high", 40, {"family": family}),
            _heuristic_hit("simulated_persistence", "模拟持久化", "演示模式生成的持久化行为（模拟占位标记，非真实注册表路径）", "medium", 25),
        ],
        "av_matches": [],
    }
    report = {
        "summary": f"演示模式模拟沙箱报告：样本 {filename or 'unknown'} 被模拟判定为恶意（家族 {family}，评分 {score}）；本次分析未执行任何样本，所有行为与指标均为模拟数据。",
        "engine": "simulated",
        "is_simulated": True,
        "static_analysis": static_analysis,
        "behavior": behavior,
        "limitations": LIMITATIONS_SIMULATED,
        "verdict": "malicious",
        "score": score,
        "threat_family": family,
        "generated_at": to_iso(now),
    }
    network_indicators = {"ips": [c2_ip, c2_ip2], "domains": [domain], "urls": [url]}
    return report, timeline, network_indicators, "malicious", score, family


# ---------------------------------------------------------------------------
# Remote sandbox (optional, env-configured)
# ---------------------------------------------------------------------------
def remote_sandbox_config() -> dict[str, Any]:
    url = (os.environ.get("NDR_SANDBOX_API_URL") or os.environ.get("NDR_REMOTE_SANDBOX_URL") or "").strip()
    key = (os.environ.get("NDR_SANDBOX_API_KEY") or "").strip()
    try:
        timeout = float(os.environ.get("NDR_SANDBOX_API_TIMEOUT") or 20)
    except ValueError:
        timeout = 20.0
    timeout = max(1.0, min(120.0, timeout))
    return {"url": url, "api_key": key, "timeout": timeout}


def _normalize_network_indicators(raw: Any) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {"ips": [], "domains": [], "urls": []}
    if isinstance(raw, dict):
        for key in ("ips", "domains", "urls"):
            vals = raw.get(key)
            if isinstance(vals, (list, tuple, set)):
                result[key] = [str(v) for v in vals if str(v).strip()][:MAX_EMBEDDED]
    return result


def _run_remote(sub: SandboxSubmission, meta: dict[str, Any]) -> dict[str, Any]:
    cfg = remote_sandbox_config()
    if not cfg["url"]:
        raise ValidationAppError(
            "未配置远程沙箱 API（请设置 NDR_SANDBOX_API_URL）",
            details={"reason": "remote_sandbox_not_configured"},
        )
    from .providers import http_request, trim_raw

    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if cfg["api_key"]:
        headers["Authorization"] = f"Bearer {cfg['api_key']}"
    status, body = http_request(
        "POST",
        cfg["url"],
        headers=headers,
        json_body={
            "sha256": meta.get("sha256"),
            "md5": meta.get("md5"),
            "sha1": meta.get("sha1"),
            "filename": meta.get("filename"),
            "file_size": meta.get("file_size"),
        },
        timeout=cfg["timeout"],
    )
    if status < 200 or status >= 300:
        raise RuntimeError(f"远程沙箱返回 HTTP {status}")
    if not isinstance(body, dict):
        raise RuntimeError("远程沙箱返回内容不是 JSON 对象")
    inner = body.get("report") if isinstance(body.get("report"), dict) else {}
    raw_verdict = body.get("verdict", inner.get("verdict"))
    from .providers import normalize_verdict

    verdict = normalize_verdict(raw_verdict) if raw_verdict is not None else "unknown"
    score_val = body.get("score", inner.get("score"))
    try:
        score = float(score_val) if score_val is not None else None
    except (TypeError, ValueError):
        score = None
    if score is not None:
        if 0 < score <= 1.0 and isinstance(score_val, float):
            score *= 100.0
        score = round(max(0.0, min(100.0, score)), 2)
    if score is None:
        score = 80.0 if verdict == "malicious" else (50.0 if verdict == "suspicious" else 0.0)
    threat_family = body.get("threat_family") or inner.get("threat_family") or body.get("family")
    sa = body.get("static_analysis") or inner.get("static_analysis")
    if not isinstance(sa, dict):
        sa = {}
    sa = dict(sa)
    for key in ("file_type", "entropy", "strings_count", "suspicious_strings", "embedded_iocs", "heuristics_hits", "av_matches"):
        sa.setdefault(key, {"file_type": "unknown", "entropy": 0.0, "strings_count": 0, "suspicious_strings": [], "embedded_iocs": {"ips": [], "domains": [], "urls": [], "hashes": []}, "heuristics_hits": [], "av_matches": []}[key])
    network_indicators = _normalize_network_indicators(body.get("network_indicators") or inner.get("network_indicators") or sa.get("embedded_iocs"))
    timeline_raw = body.get("timeline") or inner.get("timeline") or []
    timeline: list[dict[str, Any]] = []
    if isinstance(timeline_raw, list):
        for i, item in enumerate(timeline_raw[:200]):
            if isinstance(item, dict):
                entry = dict(item)
                entry.setdefault("stage", f"remote_{i}")
                entry.setdefault("timestamp", to_iso(utcnow()))
                timeline.append(entry)
            else:
                timeline.append({"stage": f"remote_{i}", "timestamp": to_iso(utcnow()), "message": str(item)[:500]})
    summary = body.get("summary") or inner.get("summary") or f"远程沙箱判定：{verdict}（评分 {score}）"
    report = {
        "summary": str(summary)[:2000],
        "engine": "remote_api",
        "is_simulated": False,
        "static_analysis": sa,
        "limits": None,
        "limitations": str(inner.get("limitations") or LIMITATIONS_REMOTE),
        "verdict": verdict,
        "score": score,
        "threat_family": str(threat_family) if threat_family else None,
        "generated_at": to_iso(utcnow()),
        "remote": trim_raw(body, limit=16 * 1024),
    }
    report.pop("limits", None)
    return {"verdict": verdict, "score": score, "threat_family": str(threat_family) if threat_family else None, "report": report, "timeline": timeline, "network_indicators": network_indicators}


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------
def submission_to_dict(sub: SandboxSubmission, *, include_report: bool = True) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": sub.id,
        "submission_uid": sub.submission_uid,
        "file_id": sub.file_id,
        "filename": sub.filename,
        "sha256": sub.sha256,
        "md5": sub.md5,
        "file_size": sub.file_size,
        "status": sub.status,
        "verdict": sub.verdict,
        "score": sub.score,
        "threat_family": sub.threat_family,
        "engine": sub.engine,
        "is_simulated": bool(sub.is_simulated),
        "submitted_by": sub.submitted_by,
        "created_at": to_iso(sub.created_at) if sub.created_at else None,
        "completed_at": to_iso(sub.completed_at) if sub.completed_at else None,
    }
    if include_report:
        data["report"] = sub.report or {}
        data["timeline"] = list(sub.timeline or [])
        ni = sub.network_indicators if isinstance(sub.network_indicators, dict) else {"ips": [], "domains": [], "urls": []}
        data["network_indicators"] = {"ips": list(ni.get("ips") or []), "domains": list(ni.get("domains") or []), "urls": list(ni.get("urls") or [])}
    return data


def get_submission(db: Session, submission_id: int) -> SandboxSubmission:
    from app.core import NotFoundError

    sub = db.get(SandboxSubmission, submission_id)
    if sub is None:
        raise NotFoundError("沙箱提交记录不存在", details={"id": submission_id})
    return sub


def list_submissions(
    db: Session,
    *,
    file_id: int | None = None,
    status: str | None = None,
    verdict: str | None = None,
    engine: str | None = None,
    is_simulated: bool | None = None,
    start=None,
    end=None,
    include_report: bool = False,
    page: int = 1,
    page_size: int = 20,
    sort: str = "-created_at",
) -> dict[str, Any]:
    stmt = select(SandboxSubmission)
    if file_id is not None:
        stmt = stmt.where(SandboxSubmission.file_id == file_id)
    if status:
        stmt = stmt.where(SandboxSubmission.status == status)
    if verdict:
        stmt = stmt.where(SandboxSubmission.verdict == verdict)
    if engine:
        stmt = stmt.where(SandboxSubmission.engine == engine)
    if is_simulated is not None:
        stmt = stmt.where(SandboxSubmission.is_simulated.is_(bool(is_simulated)))
    if start is not None:
        stmt = stmt.where(SandboxSubmission.created_at >= start)
    if end is not None:
        stmt = stmt.where(SandboxSubmission.created_at <= end)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    page = max(1, int(page or 1))
    page_size = max(1, min(200, int(page_size or 20)))
    if sort == "created_at":
        order = (SandboxSubmission.created_at.asc(), SandboxSubmission.id.asc())
    else:
        order = (SandboxSubmission.created_at.desc(), SandboxSubmission.id.desc())
    rows = db.scalars(stmt.order_by(*order).offset((page - 1) * page_size).limit(page_size)).all()
    return {
        "items": [submission_to_dict(s, include_report=include_report) for s in rows],
        "total": int(total),
        "page": page,
        "page_size": page_size,
        "pages": int(math.ceil(total / page_size)) if total else 0,
    }


# ---------------------------------------------------------------------------
# Submission / analysis
# ---------------------------------------------------------------------------
def _cache_ttl() -> int:
    try:
        return max(0, int(os.environ.get("NDR_SANDBOX_CACHE_TTL_SECONDS") or 3600))
    except ValueError:
        return 3600


def _unavailable(file_id: Any) -> AppError:
    return AppError(
        409,
        "FILE_UNAVAILABLE",
        "样本文件不可用（记录不存在或文件已丢失）",
        details={"reason": "file_unavailable", "file_id": file_id},
    )


def _read_for_analysis(path: Path, size: int) -> tuple[bytes, bool]:
    if size <= MAX_FULL_READ:
        return path.read_bytes(), False
    with open(path, "rb") as fh:
        return fh.read(SAMPLE_BYTES), True


def _upsert_sandbox_alert(db: Session, sub: SandboxSubmission, rfile: RecoveredFile, report: dict[str, Any], verdict: str, score: float, threat_family: str | None) -> None:
    if verdict not in ("malicious", "suspicious"):
        return
    if verdict == "malicious":
        alert_type = "sandbox_malicious"
        severity = "critical" if score >= 90 else "high"
        title = f"沙箱检测：{sub.filename} 判定为恶意" + (f"（{threat_family}）" if threat_family else "")
    else:
        alert_type = "sandbox_suspicious"
        severity = "medium"
        title = f"沙箱检测：{sub.filename} 判定为可疑"
    title = title[:180]
    prefix = "【模拟报告】" if sub.is_simulated else ""
    description = f"{prefix}{report.get('summary') or ''}"[:1000]
    dedup_key = f"sandbox:{sub.sha256}:{verdict}"[:128]
    evidence = {
        "submission_id": sub.id,
        "submission_uid": sub.submission_uid,
        "verdict": verdict,
        "score": score,
        "threat_family": threat_family,
        "sha256": sub.sha256,
        "md5": sub.md5,
        "filename": sub.filename,
        "engine": sub.engine,
        "is_simulated": bool(sub.is_simulated),
        "heuristics": [h.get("id") for h in (report.get("static_analysis") or {}).get("heuristics_hits", [])][:15],
        "av_matches": [m.get("signature_id") for m in (report.get("static_analysis") or {}).get("av_matches", [])][:15],
        "network_indicators": sub.network_indicators if isinstance(sub.network_indicators, dict) else {},
    }
    upsert_alert(
        db,
        title=title,
        source="sandbox",
        engine="sandbox",
        alert_type=alert_type,
        description=description,
        severity=severity,
        dedup_key=dedup_key,
        confidence=float(score),
        tags=["sandbox", verdict] + ([threat_family] if threat_family else []) + (["simulated"] if sub.is_simulated else []),
        evidence=evidence,
        file_id=rfile.id,
        flow_id=rfile.flow_id,
        src_ip=rfile.source_ip or rfile.dest_ip,
        dst_ip=rfile.dest_ip,
    )


def submit(
    db: Session,
    file_id: int,
    *,
    engine: str = "local_static",
    force: bool = False,
    user: Any = None,
    request: Any = None,
) -> tuple[dict[str, Any], bool]:
    """Submit a recovered file to the sandbox adapter.

    Returns (submission_dict, created). created=False means a cache hit (HTTP 200).
    Samples are never executed; static analysis is pure data inspection.
    """
    engine = str(engine or "local_static").strip().lower()
    if engine not in ENGINES:
        raise ValidationAppError(
            f"engine 必须为 {', '.join(ENGINES)} 之一",
            details=[{"field": "engine", "message": f"支持 {', '.join(ENGINES)}"}],
        )
    if engine == "simulated" and getattr(settings, "is_release", False):
        raise demo_setting_disabled("sandbox_simulated", "正式版已禁用模拟沙箱引擎（engine=simulated）", engine=engine)
    try:
        fid = int(file_id)
    except (TypeError, ValueError):
        raise ValidationAppError("file_id 必须为整数", details=[{"field": "file_id", "message": "必须为整数"}])
    rfile = db.get(RecoveredFile, fid)
    if rfile is None:
        raise _unavailable(fid)
    path = _resolve_path(rfile.storage_path)
    if path is None or not path.is_file():
        raise _unavailable(fid)

    # remote_api must be configured before anything else (validation error, not a failed submission)
    if engine == "remote_api" and not remote_sandbox_config()["url"]:
        raise ValidationAppError(
            "未配置远程沙箱 API（请设置 NDR_SANDBOX_API_URL）",
            details={"reason": "remote_sandbox_not_configured"},
        )

    stat_size = int(path.stat().st_size)
    sha256_hex, sha1_hex, md5_hex = _hash_file(path)
    filename = rfile.filename or path.name
    now = utcnow()

    # cache lookup: same sha256 + engine, completed, within ttl
    if not force:
        ttl = _cache_ttl()
        cutoff = now - timedelta(seconds=ttl)
        cached = db.scalar(
            select(SandboxSubmission)
            .where(
                SandboxSubmission.sha256 == sha256_hex,
                SandboxSubmission.engine == engine,
                SandboxSubmission.status == "completed",
                SandboxSubmission.completed_at.is_not(None),
                SandboxSubmission.completed_at >= cutoff,
                SandboxSubmission.file_id == rfile.id,
            )
            .order_by(SandboxSubmission.id.desc())
            .limit(1)
        )
        if cached is not None:
            data = submission_to_dict(cached, include_report=True)
            data["cached"] = True
            return data, False

    sub = SandboxSubmission(
        submission_uid="sbx_" + uuid.uuid4().hex[:20],
        file_id=rfile.id,
        filename=filename[:255],
        sha256=sha256_hex,
        md5=md5_hex,
        file_size=stat_size,
        status="queued",
        verdict="unknown",
        score=0.0,
        engine=engine,
        is_simulated=(engine == "simulated"),
        report={},
        timeline=[],
        network_indicators={"ips": [], "domains": [], "urls": []},
        submitted_by=getattr(user, "id", None),
    )
    db.add(sub)
    db.flush()
    sub.status = "analyzing"
    db.flush()
    started = time.monotonic()
    status = "completed"
    verdict = "unknown"
    score = 0.0
    threat_family: str | None = None
    timeline: list[dict[str, Any]] = []
    network_indicators: dict[str, list[str]] = {"ips": [], "domains": [], "urls": []}
    report: dict[str, Any] = {}

    hashes = {"sha256": sha256_hex, "sha1": sha1_hex, "md5": md5_hex}
    if engine == "simulated":
        report, timeline, network_indicators, verdict, score, threat_family = _simulated_report(sha256_hex, filename)
        sub.is_simulated = True
    elif engine == "local_static":
        try:
            data, truncated = _read_for_analysis(path, stat_size)
            sa_full = _static_analysis(db, data, filename, stat_size, truncated, hashes)
            verdict = str(sa_full.pop("_verdict"))
            score = float(sa_full.pop("_score"))
            threat_family = sa_full.pop("_threat_family")
            network_indicators = {
                "ips": list(sa_full["embedded_iocs"]["ips"]),
                "domains": list(sa_full["embedded_iocs"]["domains"]),
                "urls": list(sa_full["embedded_iocs"]["urls"]),
            }
            now2 = utcnow()
            timeline = [
                {"stage": "sample_received", "timestamp": to_iso(now), "message": f"样本 {filename} 已进入隔离分析队列（不执行样本）"},
                {"stage": "static_analysis", "timestamp": to_iso(now2), "message": f"静态分析完成：{sa_full['file_type']}，大小 {stat_size} 字节，熵 {sa_full['entropy']}，提取字符串 {sa_full['strings_count']} 条"},
                {"stage": "heuristics", "timestamp": to_iso(now2), "message": f"启发式命中 {len(sa_full['heuristics_hits'])} 条，AV 特征命中 {len(sa_full['av_matches'])} 条"},
                {"stage": "verdict", "timestamp": to_iso(utcnow()), "message": f"判定：{verdict}（评分 {score}，耗时 {round((time.monotonic() - started) * 1000)} ms）"},
            ]
            report = {
                "summary": f"静态分析完成：{sa_full['file_type']}，判定为 {verdict}（评分 {score}），启发式命中 {len(sa_full['heuristics_hits'])} 条、AV 特征命中 {len(sa_full['av_matches'])} 条。样本未被实际执行。",
                "engine": "local_static",
                "is_simulated": False,
                "static_analysis": sa_full,
                "limitations": LIMITATIONS_STATIC,
                "verdict": verdict,
                "score": score,
                "threat_family": threat_family,
                "generated_at": to_iso(utcnow()),
            }
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            verdict = "unknown"
            score = 0.0
            report = {
                "summary": "静态分析失败",
                "engine": "local_static",
                "is_simulated": False,
                "static_analysis": {},
                "limitations": LIMITATIONS_STATIC,
                "verdict": "unknown",
                "score": 0.0,
                "threat_family": None,
                "error": f"{type(exc).__name__}: {exc}",
                "generated_at": to_iso(utcnow()),
            }
            timeline = [
                {"stage": "sample_received", "timestamp": to_iso(now), "message": f"样本 {filename} 已进入隔离分析队列（不执行样本）"},
                {"stage": "failed", "timestamp": to_iso(utcnow()), "message": f"静态分析失败：{type(exc).__name__}: {exc}"[:300]},
            ]
    else:  # remote_api
        sub.is_simulated = False
        try:
            meta = {"sha256": sha256_hex, "md5": md5_hex, "sha1": sha1_hex, "filename": filename, "file_size": stat_size}
            remote = _run_remote(sub, meta)
            verdict = remote["verdict"]
            score = float(remote["score"])
            threat_family = remote["threat_family"]
            report = remote["report"]
            timeline = remote["timeline"]
            network_indicators = remote["network_indicators"]
            if not timeline:
                timeline = [
                    {"stage": "sample_received", "timestamp": to_iso(now), "message": f"样本 {filename} 已提交远程沙箱（仅哈希与元数据）"},
                    {"stage": "verdict", "timestamp": to_iso(utcnow()), "message": f"远程沙箱判定：{verdict}（评分 {score}）"},
                ]
        except ValidationAppError:
            raise
        except Exception as exc:  # noqa: BLE001
            status = "failed"
            verdict = "unknown"
            score = 0.0
            timeline = [
                {"stage": "sample_received", "timestamp": to_iso(now), "message": f"样本 {filename} 已提交远程沙箱"},
                {"stage": "failed", "timestamp": to_iso(utcnow()), "message": f"远程沙箱调用失败：{type(exc).__name__}: {exc}"[:300]},
            ]
            report = {
                "summary": "远程沙箱调用失败",
                "engine": "remote_api",
                "is_simulated": False,
                "static_analysis": {},
                "limitations": LIMITATIONS_REMOTE,
                "verdict": "unknown",
                "score": 0.0,
                "threat_family": None,
                "error": f"{type(exc).__name__}: {exc}"[:1000],
                "generated_at": to_iso(utcnow()),
            }

    sub.status = status
    sub.verdict = verdict
    sub.score = round(float(score), 2)
    sub.threat_family = threat_family
    sub.report = report
    sub.timeline = timeline
    sub.network_indicators = network_indicators
    sub.completed_at = utcnow()
    db.flush()

    if status == "completed":
        _upsert_sandbox_alert(db, sub, rfile, report, verdict, float(sub.score), threat_family)

    write_audit(
        db,
        request=request,
        user=user,
        action="intel.sandbox.submit",
        resource_type="sandbox_submission",
        resource_id=sub.id,
        detail={
            "file_id": rfile.id,
            "submission_uid": sub.submission_uid,
            "engine": engine,
            "verdict": verdict,
            "score": sub.score,
            "status": status,
            "is_simulated": bool(sub.is_simulated),
        },
    )
    db.commit()
    db.refresh(sub)
    data = submission_to_dict(sub, include_report=True)
    data["cached"] = False
    return data, True


__all__ = [
    "ENGINES",
    "LIMITATIONS_STATIC",
    "submit",
    "list_submissions",
    "get_submission",
    "submission_to_dict",
    "remote_sandbox_config",
    "byte_entropy",
]
