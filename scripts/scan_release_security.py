#!/usr/bin/env python3
"""溯澜 NDR 发布前敏感内容扫描器（用于打包脚本门禁）。

检查目标目录、.zip 或 .tar.gz 发布包（递归扫描嵌套 zip/tar），发现敏感文件/路径或真实凭据样式的文本即返回非零，
由构建脚本阻止产出。报告只输出规则名、路径与计数，绝不输出命中的真实值或片段。
"""
from __future__ import annotations

import argparse
import io
import os
import re
import sys
import tarfile
import zipfile
from collections import Counter

MAX_TEXT_BYTES = 4 * 1024 * 1024
MAX_ARCHIVE_DEPTH = 3

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp", ".svgz",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".so", ".dll", ".dylib",
    ".exe", ".bin", ".gz", ".whl", ".zip", ".pyc", ".pyo", ".pyd", ".class", ".jar",
}

FORBIDDEN_ANY_DIRS = {"__pycache__", ".git", ".agent-teams", "output", "backups", "quarantine"}
FORBIDDEN_ROOT_DIRS = {"data", "backups", "reports", "quarantine", "output", "pcap"}
FORBIDDEN_SUFFIXES = (
    ".pyc", ".pyo", ".key", ".pem", ".p12", ".pfx", ".jks",
    ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3", ".sqlite-wal", ".sqlite-shm",
    ".pcap", ".pcapng", ".log", ".jsonl", ".secret",
)
ENV_FORBIDDEN_BASENAMES = {".env", "ndr.env", "probe.env"}
PLACEHOLDER_MARKERS = (
    "<", ">", "...", "…", "占位", "示例", "随机", "生成", "更换", "替换", "修改", "默认", "replace",
)

PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")
SECRET_CONTENT_RULES = [
    ("private_key_header", PRIVATE_KEY_RE),
    ("jwt_token", re.compile(r"eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{8,}")),
    ("openai_style_key", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9_])(?:ghp|gho|ghu|ghs|github_pat)_[A-Za-z0-9_]{20,}")),
    ("aws_access_key", re.compile(r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("bearer_token", re.compile(r"Authorization[\"']?\s*[:=]\s*[\"']?Bearer\s+[A-Za-z0-9._~+/=-]{24,}", re.I)),
]
ENV_SECRET_KEYS = (
    "NDR_INITIAL_ADMIN_PASSWORD", "NDR_SECRET_KEY", "NDR_ENROLL_TOKEN", "PROBE_ENROLL_TOKEN",
    "NDR_ROOT_PASSWORD", "SMTP_PASSWORD", "WEBHOOK_SECRET", "OPENAI_API_KEY", "AI_API_KEY",
    "PROBE_NODE_SECRET",
)
ENV_SECRET_RE = re.compile(
    r"(?m)^[ \t]*(?:export[ \t]+)?(" + "|".join(ENV_SECRET_KEYS) + r")[ \t]*=[ \t]*(.*?)[ \t]*$"
)
STRUCT_SECRET_FIELD_RE = re.compile(
    r"(?i)\"(?:password|secret|api_key|webhook_secret|smtp_password|enrollment_token|node_secret)\"\s*:\s*\"([^\"\n]{4,})\""
)
STRUCT_EXTENSIONS = {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".env"}


def _is_placeholder(value: str) -> bool:
    raw = value.strip()
    if not raw:
        return True
    if raw.startswith("#"):
        return True
    for _ in range(2):
        raw = raw.strip()
        raw = raw.strip("\"")
        raw = raw.strip("'")
        raw = raw.rstrip("\\").strip()
    if not raw:
        return True
    if raw.startswith("$") or raw.startswith("<"):
        return True
    if any(marker in raw for marker in PLACEHOLDER_MARKERS):
        return True
    low = raw.lower()
    if low in {"changeme", "change-me", "placeholder", "example", "none", "null", "todo", "your-secret", "your_secret"}:
        return True
    if low.startswith("your-") or low.startswith("your_"):
        return True
    return False


class Scanner:
    def __init__(self, label: str, extra_secrets: list[str]) -> None:
        self.label = label
        self.extra_secrets = [s for s in extra_secrets if len(s) >= 6]
        self.files = 0
        self.archives = 0
        self.violations: list[tuple[str, str]] = []
        self.counts: Counter[str] = Counter()
        self.extra_hits = 0

    def add_violation(self, path: str, rule: str) -> None:
        self.violations.append((path, rule))
        self.counts[rule] += 1

    def check_path(self, path: str, root_aware: bool) -> None:
        norm = path.replace("\\", "/").strip("/")
        if not norm:
            return
        parts = [p for p in norm.split("/") if p not in ("", ".")]
        if not parts:
            return
        for seg in parts:
            if seg in FORBIDDEN_ANY_DIRS or seg.startswith("_pytest_run_tmp"):
                self.add_violation(norm, "forbidden_dir")
        rel_parts = parts[1:] if (root_aware and len(parts) >= 2) else parts
        if rel_parts and rel_parts[0].lower() in FORBIDDEN_ROOT_DIRS:
            self.add_violation(norm, "forbidden_root_dir")
        base = parts[-1]
        lower = base.lower()
        is_example = lower.endswith((".example", ".sample", ".template"))
        if not is_example:
            if lower in ENV_FORBIDDEN_BASENAMES or lower.startswith(".env.") or lower.endswith(".env"):
                self.add_violation(norm, "forbidden_env_file")
        if lower.startswith("initial_admin_password"):
            self.add_violation(norm, "forbidden_admin_password_file")
        if any(lower.endswith(sfx) for sfx in FORBIDDEN_SUFFIXES):
            if not (is_example and lower.endswith(".example")):
                self.add_violation(norm, "forbidden_file_type")

    def scan_text(self, path: str, text: str) -> None:
        for rule, rx in SECRET_CONTENT_RULES:
            if rx.search(text):
                self.add_violation(path, rule)
        for match in ENV_SECRET_RE.finditer(text):
            if not _is_placeholder(match.group(2)):
                self.add_violation(path, "sensitive_env_assignment")
        ext = os.path.splitext(path)[1].lower()
        if ext in STRUCT_EXTENSIONS:
            for match in STRUCT_SECRET_FIELD_RE.finditer(text):
                if not _is_placeholder(match.group(1)):
                    self.add_violation(path, "sensitive_config_field")
        for literal in self.extra_secrets:
            if literal in text:
                self.extra_hits += 1
                self.add_violation(path, "forbidden_literal")

    def scan_file_data(self, name: str, rel: str, data: bytes, depth: int) -> None:
        self.files += 1
        base = os.path.basename(name).lower()
        if base.endswith((".tar.gz", ".tgz")) and depth < MAX_ARCHIVE_DEPTH:
            self.archives += 1
            self.scan_tar_stream(io.BytesIO(data), rel, depth + 1)
            return
        if base.endswith(".zip"):
            if not base.endswith(".whl") and depth < MAX_ARCHIVE_DEPTH:
                self.archives += 1
                self.scan_zip_stream(io.BytesIO(data), rel, depth + 1)
            return
        if base.endswith(".whl"):
            return
        ext = os.path.splitext(base)[1]
        if ext in BINARY_EXTENSIONS:
            return
        if len(data) > MAX_TEXT_BYTES:
            data = data[:MAX_TEXT_BYTES]
        if b"\x00" in data[:8192]:
            return
        self.scan_text(rel, data.decode("utf-8", "replace"))

    def scan_tar_stream(self, stream: io.BytesIO, label: str, depth: int) -> None:
        try:
            tf = tarfile.open(fileobj=stream, mode="r:*")
        except Exception:
            self.add_violation(label, "unreadable_archive")
            return
        with tf:
            for member in tf.getmembers():
                self.check_path(member.name, root_aware=True)
                if not member.isfile():
                    continue
                fh = tf.extractfile(member)
                if fh is None:
                    continue
                data = fh.read()
                self.scan_file_data(member.name, member.name, data, depth)

    def scan_zip_stream(self, stream: io.BytesIO, label: str, depth: int) -> None:
        try:
            zf = zipfile.ZipFile(stream, mode="r")
        except Exception:
            self.add_violation(label, "unreadable_archive")
            return
        with zf:
            for zi in zf.infolist():
                self.check_path(zi.filename, root_aware=True)
                if zi.is_dir():
                    continue
                try:
                    data = zf.read(zi)
                except Exception:
                    self.add_violation(zi.filename, "unreadable_archive_member")
                    continue
                self.scan_file_data(zi.filename, zi.filename, data, depth)

    def scan_zip_path(self, path: str) -> None:
        self.archives += 1
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            self.add_violation(path, "unreadable_archive")
            return
        self.scan_zip_stream(io.BytesIO(data), path, 1)

    def scan_tar_path(self, path: str) -> None:
        self.archives += 1
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            self.add_violation(path, "unreadable_archive")
            return
        self.scan_tar_stream(io.BytesIO(data), path, 1)

    def scan_dir(self, root: str) -> None:
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = os.path.relpath(dirpath, root)
            for d in list(dirnames):
                rel = d if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/" + d
                self.check_path(rel + "/", root_aware=False)
            for f in filenames:
                rel = f if rel_dir == "." else rel_dir.replace(os.sep, "/") + "/" + f
                self.check_path(rel, root_aware=False)
                full = os.path.join(dirpath, f)
                if os.path.islink(full) or not os.path.isfile(full):
                    continue
                try:
                    with open(full, "rb") as fh:
                        data = fh.read()
                except OSError:
                    self.add_violation(rel, "unreadable_file")
                    continue
                self.scan_file_data(f, rel, data, 0)

    def report(self) -> int:
        seen: set[tuple[str, str]] = set()
        unique: list[tuple[str, str]] = []
        for item in self.violations:
            if item not in seen:
                seen.add(item)
                unique.append(item)
        ok = not unique
        status = "PASS" if ok else "FAIL"
        print(f"RELEASE_SECURITY_SCAN label={self.label} result={status} files={self.files} archives={self.archives} violations={len(unique)} extra_literal_hits={self.extra_hits}")
        check_names = [
            "forbidden_dir", "forbidden_root_dir", "forbidden_env_file", "forbidden_admin_password_file",
            "forbidden_file_type", "sensitive_env_assignment", "sensitive_config_field", "forbidden_literal",
        ] + [name for name, _ in SECRET_CONTENT_RULES]
        print("checks: " + " ".join(f"{name}={self.counts.get(name, 0)}" for name in check_names))
        if not ok:
            for path, rule in unique[:50]:
                print(f"  VIOLATION rule={rule} path={path}")
            if len(unique) > 50:
                print(f"  ... {len(unique) - 50} more violations omitted")
            print("RELEASE_SECURITY_SCAN_FAILED（仅列出规则与路径，不输出命中值）")
            return 1
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="溯澜 NDR 发布前敏感内容扫描")
    parser.add_argument("targets", nargs="+", help="发布暂存目录、.zip 或 .tar.gz 文件")
    parser.add_argument("--label", default="release", help="报告标签（不参与扫描）")
    args = parser.parse_args()
    raw_extra = os.environ.get("RELEASE_SCAN_SECRET_VALUES", "")
    extra = [part for part in raw_extra.split("||") if part]
    overall = 0
    for target in args.targets:
        if not os.path.exists(target):
            print(f"RELEASE_SECURITY_SCAN label={args.label} result=FAIL missing_target={target}")
            overall = 1
            continue
        sc = Scanner(args.label, extra)
        if os.path.isdir(target):
            sc.scan_dir(target)
        elif target.lower().endswith(".zip"):
            sc.scan_zip_path(target)
        elif target.lower().endswith((".tar.gz", ".tgz")):
            sc.scan_tar_path(target)
        else:
            rel = os.path.basename(target)
            sc.check_path(rel, root_aware=False)
            try:
                with open(target, "rb") as fh:
                    data = fh.read()
            except OSError:
                sc.add_violation(rel, "unreadable_file")
            else:
                sc.scan_file_data(rel, rel, data, 0)
        rc = sc.report()
        overall = overall or rc
    return overall


if __name__ == "__main__":
    sys.exit(main())
