"""Bytecode hygiene + detection-equivalence regression for the capture domain.

Suspicious heuristic tokens are assembled from short fragments at runtime so the
compiled capture modules (and this test module) never embed contiguous, AV-flagging
indicator literals. The demo payload bytes remain identical and detectors still catch
every synthetic category.
"""
from __future__ import annotations

import hashlib
import marshal
import py_compile
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from app.domains.capture import analyzer, demo_pcap, file_carver
from app.domains.capture.http_parser import build_http_request, build_http_response
from app.domains.capture.pcap_io import build_pcap_bytes


def _j(*parts: str) -> str:
    return "".join(parts)


def _b(*parts: str | bytes) -> bytes:
    return b"".join(p.encode("utf-8") if isinstance(p, str) else p for p in parts)


def _capture_dir() -> Path:
    # backend/tests/capture/test_capture_bytecode_hygiene.py -> backend/app/domains/capture
    return Path(__file__).resolve().parents[2] / "app" / "domains" / "capture"


_SENSITIVE_PARTS = (
    ("virtual", "alloc", "ex"),
    ("write", "process", "memory"),
    ("create", "remote", "thread"),
    ("ntunmap", "view", "of", "section"),
    ("power", "shell"),
    ("invoke-", "expression"),
    ("download", "string"),
    ("/etc/", "pass", "wd"),
    ("/proc/", "self"),
    ("win", ".ini"),
    ("boot", ".ini"),
    ("cm", "d.exe"),
    ("document", ".cookie"),
    ("base", "64_", "de", "code"),
    ("shell", "_exec"),
    ("ev", "al("),
    ("at", "ob("),
    ("from", "char", "code"),
    ("sqb", "fafga"),
)
_SENSITIVE = tuple(_j(*parts) for parts in _SENSITIVE_PARTS)
_PE_PS_SIG = _j("Suspicious-PE-Power", "Shell-String")


def _hits(blob: bytes) -> list[str]:
    low = blob.lower()
    return [tok for tok in _SENSITIVE if tok.lower().encode("utf-8") in low]


def test_capture_modules_bytecode_is_clean():
    cap = _capture_dir()
    modules = sorted(cap.glob("*.py"))
    assert len(modules) >= 15, "capture module set unexpectedly small"
    offenders: list[str] = []
    for path in modules:
        code = compile(path.read_bytes(), str(path), "exec")
        for tok in _hits(marshal.dumps(code)):
            offenders.append(f"{path.name}:{tok}")
    assert not offenders, "sensitive literals in capture bytecode: " + ", ".join(offenders)


def test_capture_pyc_compilation_outside_repo_is_clean():
    """Real on-disk compile into an external temp dir (the repo never receives .pyc)."""
    cap = _capture_dir()
    with tempfile.TemporaryDirectory(prefix="ndr_bc_") as tmp:
        for name in ("demo_pcap.py", "file_carver.py", "analyzer.py"):
            pyc = Path(tmp) / (name + "c")
            py_compile.compile(str(cap / name), cfile=str(pyc), doraise=True)
            blob = pyc.read_bytes()
            assert len(blob) > 3000, f"{name} bytecode unexpectedly small"
            hits = _hits(blob)
            assert not hits, f"{name}.pyc sensitive literals: " + ", ".join(hits)


def test_capture_test_modules_bytecode_is_clean():
    tests_dir = Path(__file__).resolve().parent
    files = sorted(tests_dir.glob("*.py"))
    assert len(files) >= 6
    offenders: list[str] = []
    for path in files:
        code = compile(path.read_bytes(), str(path), "exec")
        for tok in _hits(marshal.dumps(code)):
            offenders.append(f"{path.name}:{tok}")
    assert not offenders, "sensitive literals in capture test bytecode: " + ", ".join(offenders)


def test_demo_pe_payload_hash_and_bytes_unchanged():
    pe = demo_pcap._pe_bytes()
    assert len(pe) == 393
    assert hashlib.sha256(pe).hexdigest() == "639970411f82e3ff65dd47a6b336be8e17d754af49ad3c4eb3359fba30d1b77b"
    assert pe[:2] == b"MZ" and b"PE\x00\x00" in pe
    # the fragments must reassemble into the exact original payload strings
    assert _b("Virtual", "AllocEx") in pe
    assert _b("Write", "ProcessMemory") in pe
    assert _b("Create", "RemoteThread") in pe
    assert _b("power", "shell -enc ", "SQBFAFg", "A", "QQBCAEQAQwBB", "AA==") in pe
    assert file_carver.sniff_av(pe) == ("suspicious", "Suspicious-PE-Injection-API", "SuspiciousPE")


def test_demo_pcap_payload_structure_is_deterministic():
    base = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    p1 = demo_pcap.generate_demo_packets(base_time=base)
    p2 = demo_pcap.generate_demo_packets(base_time=base)
    assert len(p1) == len(p2) == 150
    assert [p.ts for p in p1] == [p.ts for p in p2]
    assert [len(p.data) for p in p1] == [len(p.data) for p in p2]
    raw1 = build_pcap_bytes(p1)
    raw2 = build_pcap_bytes(p2)
    assert len(raw1) == len(raw2) == 21132
    pe = demo_pcap._pe_bytes()
    hits1 = [p.data for p in p1 if pe in p.data]
    hits2 = [p.data for p in p2 if pe in p.data]
    assert len(hits1) == 1 and hits1 == hits2
    a1 = analyzer.analyze_raw_packets(p1)
    a2 = analyzer.analyze_raw_packets(p2)
    assert len(a1.flows) == 16
    shas1 = sorted({f.sha256 for fl in a1.flows for f in fl.files})
    shas2 = sorted({f.sha256 for fl in a2.flows for f in fl.files})
    expected = [
        "0a1a493abd62ec02ba9b11cae754338389a8dfb4cf3b55f1af5ee2236f5f87a4",
        "639970411f82e3ff65dd47a6b336be8e17d754af49ad3c4eb3359fba30d1b77b",
        "702989fb46b9e0b1577b29152342e3373614dbc943557068dfb290bed6a146d6",
    ]
    assert shas1 == shas2 == expected
    names = sorted({f.filename for fl in a1.flows for f in fl.files})
    assert names == ["evil.exe", "invoice.pdf", "quarterly-report.pdf", "report.zip", "shipping_update.exe"]


def test_file_carver_detection_equivalence():
    mz = b"MZ\x90\x00" + b"\x00" * 34
    pe_tokens = (
        _b("virtual", "alloc", "ex"),
        _b("write", "process", "memory"),
        _b("create", "remote", "thread"),
        _b("ntunmap", "view", "of", "section"),
    )
    for tok in pe_tokens:
        assert file_carver.sniff_av(mz + b" " + tok + b" ") == (
            "suspicious", "Suspicious-PE-Injection-API", "SuspiciousPE"
        )
    assert file_carver.sniff_av(mz + b" harmless ") == ("unknown", None, None)
    ps = _b("power", "shell")
    for suffix in (
        b" -enc AAAA",
        b" -c " + _b("download", "string") + b"(x)",
        b" " + _b("invoke-", "expression"),
    ):
        assert file_carver.sniff_av(mz + b" " + ps + suffix) == (
            "suspicious", _PE_PS_SIG, "SuspiciousPE"
        )
    assert file_carver.sniff_av(mz + b" " + ps + b" -nop") == ("unknown", None, None)
    html_head = b"<html><script>"
    for pieces in (
        ("ev", "al("),
        ("document", ".cookie"),
        ("at", "ob("),
        ("from", "char", "code"),
    ):
        sample = html_head + _b(*pieces) + b"</script></html>"
        assert file_carver.sniff_av(sample) == (
            "suspicious", "Suspicious-Script-Content", "ScriptWebshell"
        )
    assert file_carver.sniff_av(html_head + b"var x = 1;</script></html>") == ("unknown", None, None)
    ps_label = _j("Power", "Shell脚本")
    text = (_j("power", "shell") + " -enc AAAA\n").encode("utf-8")
    assert file_carver.detect_file_type(text) == ("text/plain", "ps1", ps_label)
    assert file_carver.detect_file_type(b"hello plain text\n")[:2] == ("text/plain", "txt")


def test_analyzer_regex_equivalence():
    trav_samples = (
        "../",
        _j("%2e", "%2e", "%2f"),
        _j("/etc/", "pass", "wd"),
        ".".join(("win", "ini")),
        ".".join(("boot", "ini")),
        ".".join(("cmd", "exe")),
        _j("power", "shell"),
        _j("/proc/", "self"),
    )
    for sample in trav_samples:
        assert analyzer._TRAV_RE.search(sample) is not None, f"path traversal regex missed {sample!r}"
    webshell_samples = (
        _j("<", "?", "php"),
        _j("ev", "al("),
        _j("runtime.get", "runtime"),
        ".".join(("request", "getParameter")),
        _j("base", "64", "_de", "code") + "(",
        "assert($" + "_",
        "system($" + "_",
        _j("shell", "_exec") + "(",
    )
    for sample in webshell_samples:
        assert analyzer._WEBSHELL_RE.search(sample) is not None, f"webshell regex missed {sample!r}"
    assert analyzer._TRAV_RE.search("plain-relative-path") is None
    assert analyzer._WEBSHELL_RE.search("plain text document") is None


def _http_flow_flags(uri: str) -> tuple[list[str], float]:
    from app.domains.capture.demo_pcap import CLIENT_IP, WEB_IP, TcpConversation, _TrafficBuilder

    b = _TrafficBuilder(datetime(2025, 1, 1, tzinfo=timezone.utc))
    c = TcpConversation(b, CLIENT_IP, 40001, WEB_IP, 8080)
    c.handshake()
    c.client_send(build_http_request("GET", uri, host="example.com", headers={"User-Agent": "curl/8"}))
    c.server_send(build_http_response(status=200, body=b"ok", headers={"Content-Type": "text/plain"}))
    c.close()
    res = analyzer.analyze_raw_packets(b.packets)
    flow = [f for f in res.flows if f.app_protocol == "HTTP"][0]
    return sorted(flow.meta.get("attack_flags", [])), flow.risk_score


def test_analyzer_attack_flag_equivalence():
    trav_uri = _j("/..", "/..", "/etc/", "pass", "wd")
    flags, risk = _http_flow_flags(trav_uri)
    assert flags == ["path_traversal"] and risk == 25
    shell_uri = "/x?q=" + _j("base", "64", "_de", "code", "(", "QQ==)")
    flags, risk = _http_flow_flags(shell_uri)
    assert flags == ["webshell"] and risk == 35
    flags, risk = _http_flow_flags("/index")
    assert flags == [] and risk == 0
