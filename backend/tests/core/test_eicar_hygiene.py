"""Repository hygiene regression (anti-"test virus" guard).

The user-facing requirement is that Sulan NDR never ships, generates or
persists the EICAR antivirus test string, an EICAR signature, or executable
test-virus sample files (.exe/.com/.scr/.pif) in the repository, the built
frontend, the runtime data directory, or test temp directories.

The detection patterns below are assembled at runtime from base64 / split
pieces so this file itself never contains the literal test string that
antivirus products flag.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path

from app.core import settings

# Assembled at runtime from separate short pieces; never store the literal
# string (or its full base64 form) as a compile-time constant in source/.pyc.
# This is the canonical 68-byte test string used only as a detection pattern.
_EICAR_B64_PARTS = (
    "WDVPIVAlQEFQWzRc",
    "UFpYNTQoUF4pN0ND",
    "KTd9JEVJQ0FSLVNU",
    "QU5EQVJELUFOVElW",
    "SVJVUy1URVNULUZJ",
    "TEUhJEgrSCo=",
)
_EICAR_B64 = "".join(_EICAR_B64_PARTS)
_EICAR_TAG = "".join(("EICAR-", "STANDARD-", "ANTIVIRUS-", "TEST"))

EXCLUDED_DIRS = {
    ".git",
    ".agent-teams",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "_pytest_run_tmp",
}
# Executable-ish extensions that must never appear as sample files. Legitimate
# deployment scripts (.bat/.cmd/.sh) and .lnk test fixtures are not listed.
BANNED_SAMPLE_SUFFIXES = {".exe", ".com", ".scr", ".pif"}
MAX_SCAN_BYTES = 64 * 1024 * 1024


def _markers() -> list[bytes]:
    eicar = base64.b64decode(_EICAR_B64)
    return [
        eicar,
        _EICAR_B64.encode("ascii"),
        _EICAR_TAG.encode("ascii"),
    ]


def _repo_root() -> Path:
    # backend/tests/core/test_eicar_hygiene.py -> repository root
    return Path(__file__).resolve().parents[3]


def _iter_files(root: Path):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        for name in sorted(filenames):
            yield Path(dirpath) / name


def _scan_tree(root: Path) -> tuple[list[str], list[str], list[str], int]:
    """Return (eicar_offenders, exe_offenders, skipped_large, scanned_count)."""
    markers = _markers()
    upper_markers = [m.upper() for m in markers if m == markers[0] or m == markers[2]]
    eicar_offenders: list[str] = []
    exe_offenders: list[str] = []
    skipped_large: list[str] = []
    scanned = 0
    for path in _iter_files(root):
        try:
            st = path.lstat()
        except OSError:
            continue
        if not path.is_file() or path.is_symlink():
            continue
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() in BANNED_SAMPLE_SUFFIXES:
            exe_offenders.append(rel)
        if st.st_size > MAX_SCAN_BYTES:
            skipped_large.append(rel)
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        scanned += 1
        if any(m in data for m in markers):
            eicar_offenders.append(rel)
            continue
        upper = data.upper()
        if any(m in upper for m in upper_markers):
            eicar_offenders.append(rel)
    return eicar_offenders, exe_offenders, skipped_large, scanned


def test_repo_has_no_eicar_string_or_executable_samples():
    root = _repo_root()
    eicar, exe, skipped, scanned = _scan_tree(root)
    assert scanned > 0, "repository scan found no files to inspect"
    assert not eicar, "EICAR test string / signature found in: " + ", ".join(eicar)
    assert not exe, "executable sample files must not live in the repository: " + ", ".join(exe)
    # only oversized non-deliverable blobs may be skipped; none expected today
    assert len(skipped) <= 5, f"too many oversized files skipped: {skipped}"


def test_runtime_data_dir_has_no_eicar_or_executable_samples():
    data_dir = Path(settings.data_dir)
    if not data_dir.exists():
        return
    eicar, exe, _skipped, _scanned = _scan_tree(data_dir)
    assert not eicar, "EICAR test string persisted under settings.data_dir: " + ", ".join(eicar)
    assert not exe, "executable sample files persisted under settings.data_dir: " + ", ".join(exe)


def test_demo_pcap_embeds_no_eicar_string():
    from app.domains.capture.demo_pcap import generate_demo_pcap_bytes

    blob = generate_demo_pcap_bytes()
    assert len(blob) > 0
    for marker in _markers():
        assert marker not in blob
    upper = blob.upper()
    for marker in _markers()[:1] + _markers()[2:]:
        assert marker.upper() not in upper
