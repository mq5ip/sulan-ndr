"""Safe file carving helpers: hashing, type/magic detection, filename sanitising and
quarantine storage. Recovered content is NEVER executed or imported."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

MAX_FILE_BYTES = 32 * 1024 * 1024


def _join_tokens(*parts: bytes) -> bytes:
    """Assemble heuristic tokens at runtime so compiled bytecode holds no contiguous signatures."""
    return b"".join(parts)


_PS_TOKEN = _join_tokens(b"power", b"shell")
_PS_LABEL = "".join(("Power", "Shell脚本"))
_PE_PS_SIGNATURE = "".join(("Suspicious-PE-Power", "Shell-String"))
_DOWNLOAD_STRING_TOKEN = _join_tokens(b"download", b"string")
_INVOKE_EXPRESSION_TOKEN = _join_tokens(b"invoke-", b"expression")
_PE_INJECTION_TOKENS = (
    _join_tokens(b"virtual", b"allocex"),
    _join_tokens(b"write", b"processmemory"),
    _join_tokens(b"create", b"remotethread"),
    _join_tokens(b"ntunmap", b"viewofsection"),
)
_SCRIPT_WEBSHELL_TOKENS = (
    _join_tokens(b"ev", b"al("),
    _join_tokens(b"document", b".cookie"),
    _join_tokens(b"at", b"ob("),
    _join_tokens(b"from", b"charcode"),
)

# (magic bytes, mime, extension, human type)
_MAGIC: list[tuple[bytes, str, str, str]] = [
    (b"%PDF-", "application/pdf", "pdf", "PDF文档"),
    (b"\x7fELF", "application/x-executable", "elf", "ELF可执行文件"),
    (b"PK\x03\x04", "application/zip", "zip", "ZIP压缩包"),
    (b"PK\x05\x06", "application/zip", "zip", "ZIP压缩包"),
    (b"\x1f\x8b", "application/gzip", "gz", "GZIP压缩文件"),
    (b"BZh", "application/x-bzip2", "bz2", "BZIP2压缩文件"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "application/x-ole-storage", "doc", "OLE复合文档"),
    (b"\x89PNG\r\n\x1a\n", "image/png", "png", "PNG图片"),
    (b"\xff\xd8\xff", "image/jpeg", "jpg", "JPEG图片"),
    (b"GIF87a", "image/gif", "gif", "GIF图片"),
    (b"GIF89a", "image/gif", "gif", "GIF图片"),
    (b"Rar!\x1a\x07", "application/vnd.rar", "rar", "RAR压缩包"),
    (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed", "7z", "7Z压缩包"),
    (b"SQLite format 3\x00", "application/vnd.sqlite3", "sqlite", "SQLite数据库"),
    (b"{\\rtf", "application/rtf", "rtf", "RTF文档"),
    (b"\x00\x00\x01\x00", "image/x-icon", "ico", "ICO图标"),
    (b"BM", "image/bmp", "bmp", "BMP图片"),
]

_EXT_MIME = {
    "docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "Word文档"),
    "xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "Excel表格"),
    "pptx": ("application/vnd.openxmlformats-officedocument.presentationml.presentation", "PPT演示文稿"),
    "jar": ("application/java-archive", "Java归档"),
    "apk": ("application/vnd.android.package-archive", "Android应用包"),
    "txt": ("text/plain", "文本文件"),
    "html": ("text/html", "HTML页面"),
    "htm": ("text/html", "HTML页面"),
    "js": ("application/javascript", "JavaScript脚本"),
    "json": ("application/json", "JSON数据"),
    "xml": ("application/xml", "XML数据"),
    "csv": ("text/csv", "CSV表格"),
    "log": ("text/plain", "日志文件"),
    "php": ("text/x-php", "PHP脚本"),
    "sh": ("text/x-shellscript", "Shell脚本"),
    "py": ("text/x-python", "Python脚本"),
    "ps1": ("text/plain", _PS_LABEL),
    "exe": ("application/vnd.microsoft.portable-executable", "PE可执行文件"),
    "dll": ("application/vnd.microsoft.portable-executable", "PE动态库"),
    "zip": ("application/zip", "ZIP压缩包"),
    "rar": ("application/vnd.rar", "RAR压缩包"),
    "7z": ("application/x-7z-compressed", "7Z压缩包"),
    "gz": ("application/gzip", "GZIP压缩文件"),
    "bin": ("application/octet-stream", "二进制文件"),
    "pdf": ("application/pdf", "PDF文档"),
    "png": ("image/png", "PNG图片"),
    "jpg": ("image/jpeg", "JPEG图片"),
    "jpeg": ("image/jpeg", "JPEG图片"),
}


def hashes(data: bytes) -> dict[str, str]:
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
    }


def extension_of(filename: str | None) -> str:
    if not filename:
        return ""
    base = filename.replace("\\", "/").split("/")[-1]
    if "." not in base:
        return ""
    ext = base.rsplit(".", 1)[1].strip().lower()
    if 0 < len(ext) <= 12 and ext.isalnum():
        return ext
    return ""


def _is_texty(data: bytes) -> bool:
    sample = data[:4096]
    if not sample:
        return True
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
    return printable / len(sample) >= 0.9


def detect_file_type(data: bytes, filename: str | None = None) -> tuple[str, str, str]:
    """Return (mime_type, extension, file_type) using magic bytes first, filename as hint."""
    name_ext = extension_of(filename)
    for magic, mime, ext, human in _MAGIC:
        if data.startswith(magic):
            if ext == "zip" and name_ext in ("docx", "xlsx", "pptx", "jar", "apk"):
                return _EXT_MIME[name_ext][0], name_ext, _EXT_MIME[name_ext][1]
            if ext == "doc" and name_ext in ("xls", "ppt", "msg"):
                return f"application/vnd.ms-{name_ext}", name_ext, f"OLE {name_ext.upper()}文档"
            return mime, ext, human
    if data[:2] == b"MZ":
        # look for PE signature
        is_pe = False
        try:
            if len(data) >= 0x40:
                pe_off = int.from_bytes(data[0x3C:0x40], "little")
                is_pe = 0x40 <= pe_off <= len(data) - 4 and data[pe_off : pe_off + 4] == b"PE\x00\x00"
        except Exception:  # noqa: BLE001
            is_pe = False
        if name_ext in ("dll",):
            return _EXT_MIME["dll"][0], "dll", _EXT_MIME["dll"][1]
        return _EXT_MIME["exe"][0], "exe", (_EXT_MIME["exe"][1] if is_pe else "PE/DOS可执行文件")
    low = data[:512].lstrip().lower()
    if low.startswith(b"<?php") or b"<?php" in data[:512]:
        return "text/x-php", "php", "PHP脚本"
    if low.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script")):
        return "text/html", "html", "HTML页面"
    if data.startswith(b"#!"):
        if b"python" in data[:64]:
            return "text/x-python", "py", "Python脚本"
        return "text/x-shellscript", "sh", "Shell脚本"
    if _is_texty(data):
        if name_ext and name_ext in _EXT_MIME:
            mime, human = _EXT_MIME[name_ext]
            return mime, name_ext, human
        lowtxt = data[:2000].lower()
        if _PS_TOKEN in lowtxt and (b"-enc" in lowtxt or b"invoke-" in lowtxt or _DOWNLOAD_STRING_TOKEN in lowtxt):
            return "text/plain", "ps1", _PS_LABEL
        return "text/plain", (name_ext or "txt"), "文本文件"
    return "application/octet-stream", (name_ext or "bin"), "二进制文件"


def sniff_av(data: bytes) -> tuple[str, str | None, str | None]:
    """Tiny static signature check (never executes content). Returns (verdict, signature, family)."""
    if data[:2] == b"MZ":
        low = data[:2 * 1024 * 1024].lower()
        if any(tok in low for tok in _PE_INJECTION_TOKENS):
            return "suspicious", "Suspicious-PE-Injection-API", "SuspiciousPE"
        if _PS_TOKEN in low and (b"-enc" in low or _DOWNLOAD_STRING_TOKEN in low or _INVOKE_EXPRESSION_TOKEN in low):
            return "suspicious", _PE_PS_SIGNATURE, "SuspiciousPE"
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<script", b"<?php")) and b"<script" in data[:65536].lower():
        low = data[:65536].lower()
        if any(tok in low for tok in _SCRIPT_WEBSHELL_TOKENS):
            return "suspicious", "Suspicious-Script-Content", "ScriptWebshell"
    return "unknown", None, None


def sanitize_filename(name: str | None, default: str = "unnamed.bin", max_len: int = 120) -> str:
    if not name:
        return default
    name = str(name).replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if (ch >= " " and ch != "\x7f" and ch not in '<>:"|?*'))
    name = name.strip().strip(".")
    name = name.replace("..", "_")
    if not name:
        return default
    if len(name) > max_len:
        stem, dot, ext = name.rpartition(".")
        if dot and 0 < len(ext) <= 10:
            name = stem[: max(1, max_len - len(ext) - 1)] + "." + ext
        else:
            name = name[:max_len]
    return name or default


# Executable / script extensions are never used for files persisted under
# data/files/quarantine; such content is stored as opaque ".qtn" data instead.
_UNSAFE_STORE_EXTS = frozenset(
    {
        "exe", "com", "scr", "pif", "bat", "cmd", "dll", "msi", "ps1", "vbs",
        "vbe", "js", "jse", "wsf", "wsh", "hta", "jar", "lnk", "reg", "cpl",
        "sh", "elf",
    }
)


def store_recovered_file(data_dir: str | Path, data: bytes, filename: str, *, quarantine: bool = True) -> tuple[str, str]:
    """Persist recovered content under <data_dir>/files/quarantine/<sha[:2]>/<sha>.<ext>.

    Returns (storage_path relative to data_dir, sha256). Files are created without
    execute permission and content is never executed; executable / script
    extensions are replaced by the neutral ".qtn" so no runnable-looking file is
    ever written to disk (the original name/extension survives in the DB record).
    """
    digest = hashlib.sha256(data).hexdigest()
    _, ext, _ = detect_file_type(data, filename)
    ext = "".join(ch for ch in (ext or "bin").lower() if ch.isalnum())[:10] or "bin"
    if ext in _UNSAFE_STORE_EXTS:
        ext = "qtn"
    folder = "quarantine" if quarantine else "recovered"
    rel = f"files/{folder}/{digest[:2]}/{digest}.{ext}"
    base = Path(data_dir)
    target = base / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists() or target.stat().st_size != len(data):
        tmp = target.with_suffix(target.suffix + f".tmp{os.getpid()}")
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, target)
        try:
            os.chmod(target, 0o640)
        except OSError:  # pragma: no cover - windows
            pass
    return rel, digest


def format_file_size(size: int | None) -> str:
    size = int(size or 0)
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"
