"""AV signature engine: hashes, byte/string patterns and static heuristics.

Samples are only ever read as bytes; nothing is executed.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import math
import os
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

MAX_FULL_SCAN_BYTES = 50 * 1024 * 1024
HEAD_SCAN_BYTES = 10 * 1024 * 1024
TAIL_SCAN_BYTES = 2 * 1024 * 1024
HIGH_ENTROPY_THRESHOLD = 7.2

_DANGEROUS_EXT = {
    "exe", "scr", "bat", "cmd", "com", "pif", "vbs", "vbe", "js", "jse", "wsf", "wsh",
    "hta", "jar", "ps1", "lnk", "reg", "msi", "docm", "xlsm", "pptm", "cpl", "scf",
}


@dataclass
class AVMatch:
    signature: Any
    match_type: str
    offset: Optional[int] = None
    evidence: dict = field(default_factory=dict)


def file_hashes(path: str) -> dict:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    size = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest(), "size": size}


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


def _hex_to_bytes(value: str) -> Optional[bytes]:
    try:
        cleaned = "".join(str(value).split())
        if len(cleaned) % 2 != 0:
            return None
        return bytes.fromhex(cleaned)
    except Exception:  # noqa: BLE001
        return None


def _pattern_bytes(sig: Any) -> bytes:
    pattern = str(getattr(sig, "pattern", "") or "")
    encoding = str(getattr(sig, "pattern_encoding", "ascii") or "ascii").lower()
    match_type = str(getattr(sig, "match_type", "") or "").lower()
    if match_type == "byte_pattern" or encoding == "hex":
        raw = _hex_to_bytes(pattern)
        if raw is not None:
            return raw
        return pattern.encode("utf-8")
    if encoding == "base64":
        try:
            txt = pattern.strip()
            pad = "=" * ((4 - len(txt) % 4) % 4)
            return base64.b64decode(txt + pad)
        except (binascii.Error, ValueError):
            return pattern.encode("utf-8")
    return pattern.encode("utf-8")


def _ext_matches(file_types: Iterable[Any], filename: str, file_type: Optional[str]) -> bool:
    want = [str(x).strip().lower().lstrip(".") for x in (file_types or []) if x]
    if not want:
        return True
    lower_name = (filename or "").lower()
    ft = (file_type or "").lower().lstrip(".")
    for w in want:
        if ft and (w == ft or w in ft or ft in w):
            return True
        if lower_name.endswith("." + w) or ("." + w) in lower_name:
            return True
        if w in lower_name:
            return True
    return False


class ScanSegments:
    def __init__(self, segments: list[tuple[int, bytes]], size: int, truncated: bool):
        self.segments = segments
        self.size = size
        self.truncated = truncated
        # r16: a batch scans the same file bytes against thousands of
        # signatures.  Lower-casing every segment once (lazily, only for
        # case-insensitive lookups) is observably identical to calling
        # data.lower() inside each find_ne_bytes_ci() but avoids rebuilding
        # the same lowered copy for every signature.
        self._lower_segments: Optional[list[tuple[int, bytes]]] = None

    def _lowered(self) -> list[tuple[int, bytes]]:
        if self._lower_segments is None:
            self._lower_segments = [(base, data.lower()) for base, data in self.segments]
        return self._lower_segments

    def find_ne_bytes(self, needle: bytes, offset: Optional[int] = None) -> Optional[int]:
        if not needle:
            return None
        if offset is not None:
            if offset < 0 or offset + len(needle) > self.size:
                return None
            for base, data in self.segments:
                if base <= offset and offset + len(needle) <= base + len(data):
                    rel = offset - base
                    if data[rel:rel + len(needle)] == needle:
                        return offset
                    return None
            return None
        for base, data in self.segments:
            idx = data.find(needle)
            if idx >= 0:
                return base + idx
        return None

    def find_ne_bytes_ci(self, needle: bytes, offset: Optional[int] = None) -> Optional[int]:
        if not needle:
            return None
        low = needle.lower()
        if offset is not None:
            if offset < 0 or offset + len(needle) > self.size:
                return None
            for base, data in self.segments:
                if base <= offset and offset + len(needle) <= base + len(data):
                    rel = offset - base
                    if data[rel:rel + len(needle)].lower() == low:
                        return offset
                    return None
            return None
        for base, data in self._lowered():
            idx = data.find(low)
            if idx >= 0:
                return base + idx
        return None

    def head(self) -> bytes:
        return self.segments[0][1] if self.segments else b""

    def combined(self) -> bytes:
        return b"".join(data for _, data in self.segments)


def read_segments(path: str) -> tuple[list[tuple[int, bytes]], int, bool]:
    size = os.path.getsize(path)
    if size <= MAX_FULL_SCAN_BYTES:
        with open(path, "rb") as fh:
            data = fh.read()
        return [(0, data)], size, False
    with open(path, "rb") as fh:
        head = fh.read(HEAD_SCAN_BYTES)
        fh.seek(max(0, size - TAIL_SCAN_BYTES))
        tail = fh.read(TAIL_SCAN_BYTES)
    return [(0, head), (size - len(tail), tail)], size, True


def _to_hex(data: bytes, limit: int = 64) -> str:
    return data[:limit].hex()


def _heuristic(sig: Any, segs: ScanSegments, filename: str, file_type: Optional[str], full_data_for_entropy: Optional[bytes] = None) -> Optional[AVMatch]:
    name = str(getattr(sig, "pattern", "") or "").strip().lower()
    detail: dict = {}
    head = segs.head()
    combined = segs.combined()
    all_bytes = full_data_for_entropy if full_data_for_entropy is not None else combined
    if name == "double_extension":
        lower = (filename or "").lower()
        parts = lower.split(".")
        ok = False
        idx = None
        if len(parts) >= 3:
            last = parts[-1]
            if last in _DANGEROUS_EXT:
                ok = True
                idx = lower.rfind("." + last)
        if not ok:
            return None
        detail = {"heuristic": name, "filename": filename or "", "offset": idx}
        return AVMatch(signature=sig, match_type="heuristic", offset=idx, evidence=detail)
    if name == "high_entropy":
        min_size = getattr(sig, "min_file_size", None) or 512
        ent = entropy(all_bytes)
        if len(all_bytes) < min_size or ent <= HIGH_ENTROPY_THRESHOLD:
            return None
        detail = {"heuristic": name, "entropy": round(ent, 4), "sample_bytes": len(all_bytes)}
        return AVMatch(signature=sig, match_type="heuristic", offset=0, evidence=detail)
    if name == "embedded_exe":
        pos = 0
        limit = min(len(combined), 4 * 1024 * 1024)
        while True:
            idx = combined.find(b"MZ", pos, limit)
            if idx < 0:
                return None
            if idx > 0 and idx + 0x40 <= len(combined):
                try:
                    pe_off = int.from_bytes(combined[idx + 0x3c:idx + 0x40], "little")
                    if 0x40 <= pe_off <= 0x10000 and idx + pe_off + 4 <= len(combined) and combined[idx + pe_off:idx + pe_off + 4] == b"PE\x00\x00":
                        detail = {"heuristic": name, "offset": idx, "marker": "MZ+PE"}
                        return AVMatch(signature=sig, match_type="heuristic", offset=idx, evidence=detail)
                except Exception:  # noqa: BLE001
                    pass
            pos = idx + 1
    if name == "pe_packed":
        if not combined.startswith(b"MZ"):
            return None
        packed_markers = [b"UPX0", b"UPX1", b"UPX!", b".aspack", b".ASPack", b".themida", b".vmp0", b".vmp1", b"MPRESS1", b"MPRESS2", b".petite", b".packed", b"ASPack", b"PECompact", b"FSG!", b".MPRESS"]
        for marker in packed_markers:
            idx = combined.find(marker)
            if idx >= 0:
                detail = {"heuristic": name, "marker": marker.decode("latin-1"), "offset": idx}
                return AVMatch(signature=sig, match_type="heuristic", offset=idx, evidence=detail)
        return None
    if name == "elf_upx":
        if not combined.startswith(b"\x7fELF"):
            return None
        for marker in (b"UPX!", b"UPX0", b"UPX1", b"$Info: This file is packed with the UPX"):
            idx = combined.find(marker)
            if idx >= 0:
                detail = {"heuristic": name, "marker": marker.decode("latin-1"), "offset": idx}
                return AVMatch(signature=sig, match_type="heuristic", offset=idx, evidence=detail)
        return None
    if name == "script_obfuscated":
        low = combined[: 2 * 1024 * 1024].lower()
        markers: list[bytes] = []
        for m in (b"fromcharcode", b"atob(", b"unescape(", b"frombase64string", b"-encodedcommand", b"eval("):
            idx = low.find(m)
            if idx >= 0:
                markers.append(m)
        strong = (b"fromcharcode" in markers and b"eval(" in markers) or (b"atob(" in markers and b"eval(" in markers) or b"-encodedcommand" in markers
        if not strong:
            # long base64-like blob (>400 chars) combined with a decoding call
            import re as _re
            if _re.search(rb"[a-z0-9+/]{400,}={0,2}", low) and (b"eval" in low or b"decode" in low):
                strong = True
        if not strong:
            return None
        detail = {"heuristic": name, "markers": [m.decode("latin-1") for m in markers]}
        return AVMatch(signature=sig, match_type="heuristic", offset=0, evidence=detail)
    return None


def _eligible(sig: Any, *, size: int, filename: str, file_type: Optional[str]) -> bool:
    if getattr(sig, "enabled", True) is False:
        return False
    min_size = getattr(sig, "min_file_size", None)
    max_size = getattr(sig, "max_file_size", None)
    if min_size is not None and size < int(min_size):
        return False
    if max_size is not None and size > int(max_size):
        return False
    fts = getattr(sig, "file_types", None) or []
    if fts and not _ext_matches(fts, filename, file_type):
        return False
    return True


def scan_signatures(
    signatures: Iterable[Any],
    *,
    path: Optional[str] = None,
    data: Optional[bytes] = None,
    hashes: Optional[dict] = None,
    filename: str = "",
    file_type: Optional[str] = None,
) -> list[AVMatch]:
    """Run AV signatures over a file. Returns all matches (one per signature)."""
    if hashes is None:
        if path is None:
            raise ValueError("path or hashes required")
        hashes = file_hashes(path)
    size = int(hashes.get("size", len(data) if data is not None else 0))
    segs: Optional[ScanSegments] = None
    matches: list[AVMatch] = []
    for sig in signatures:
        if sig is None or not _eligible(sig, size=size, filename=filename, file_type=file_type):
            continue
        mtype = str(getattr(sig, "match_type", "") or "").lower()
        pattern = str(getattr(sig, "pattern", "") or "")
        result: Optional[AVMatch] = None
        if mtype in ("hash_md5", "hash_sha1", "hash_sha256"):
            key = mtype.split("_", 1)[1]
            actual = str(hashes.get(key, "") or "").lower()
            if actual and actual == pattern.strip().lower():
                result = AVMatch(signature=sig, match_type=mtype, offset=None, evidence={"hash_type": key, "hash": actual})
        elif mtype in ("byte_pattern", "string"):
            if segs is None:
                if data is not None:
                    truncated = False
                    if len(data) > MAX_FULL_SCAN_BYTES:
                        head = data[:HEAD_SCAN_BYTES]
                        tail = data[-TAIL_SCAN_BYTES:]
                        segs = ScanSegments([(0, head), (len(data) - len(tail), tail)], len(data), True)
                        truncated = True
                    else:
                        segs = ScanSegments([(0, data)], len(data), False)
                else:
                    try:
                        segments, real_size, truncated = read_segments(path)  # type: ignore[arg-type]
                    except OSError:
                        continue
                    segs = ScanSegments(segments, real_size, truncated)
            needle = _pattern_bytes(sig)
            cs = bool(getattr(sig, "case_sensitive", False))
            off = getattr(sig, "offset", None)
            if needle:
                found = segs.find_ne_bytes(needle, off) if cs else segs.find_ne_bytes_ci(needle, off)
                if found is not None:
                    evidence: dict = {"offset": found, "matched_hex": _to_hex(needle)}
                    if segs.truncated:
                        evidence["truncated_scan"] = True
                    result = AVMatch(signature=sig, match_type=mtype, offset=found, evidence=evidence)
        elif mtype == "heuristic":
            if segs is None:
                if data is not None:
                    if len(data) > MAX_FULL_SCAN_BYTES:
                        head = data[:HEAD_SCAN_BYTES]
                        tail = data[-TAIL_SCAN_BYTES:]
                        segs = ScanSegments([(0, head), (len(data) - len(tail), tail)], len(data), True)
                    else:
                        segs = ScanSegments([(0, data)], len(data), False)
                else:
                    try:
                        segments, real_size, truncated = read_segments(path)  # type: ignore[arg-type]
                    except OSError:
                        continue
                    segs = ScanSegments(segments, real_size, truncated)
            result = _heuristic(sig, segs, filename, file_type, full_data_for_entropy=data)
        if result is not None:
            matches.append(result)
    return matches
