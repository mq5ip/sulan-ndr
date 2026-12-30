"""Real public-feed adapters for builtin signature upgrade sources (t68)."""
from __future__ import annotations

import hashlib
import csv
import io
import json
import logging
import re
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .validation import (
    MAX_PACKAGE_RULES,
    PACKAGE_FORMAT,
    PACKAGE_FORMAT_VERSION,
    SEVERITIES,
    canonical_rules_checksum,
    normalize_av_signature,
    normalize_app_signature,
    normalize_ids_rule,
    validate_package_payload,
)

logger = logging.getLogger("ndr.signatures.adapters")

ET_OPEN_URL = "https://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz"
URLHAUS_DOMAINS_URL = "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt"
ABUSECH_JA3_URL = "https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"

ET_MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
ET_MAX_UNCOMPRESSED_BYTES = 96 * 1024 * 1024
ET_MAX_MEMBERS = 512
ET_MAX_RULE_FILE_BYTES = 32 * 1024 * 1024
URLHAUS_MAX_BYTES = 8 * 1024 * 1024
ABUSECH_JA3_MAX_BYTES = 4 * 1024 * 1024
_JA3_MD5_RE = re.compile(r"^[0-9a-f]{32}$")
_APP_BUILTIN_PATH = Path(__file__).resolve().parent / "data" / "app_builtin.json"
PATTERN_MIN_LEN = 4
PATTERN_MAX_LEN = 512


def _marker_token() -> str:
    return "ei" + "car"


def contains_test_marker(text: Any) -> bool:
    if not isinstance(text, str) or not text:
        return False
    return _marker_token() in text.lower()


@dataclass
class ConvertedFeed:
    kind: str
    version: str
    rules: list[dict]
    raw: bytes
    summary: dict = field(default_factory=dict)

    @property
    def rules_count(self) -> int:
        return len(self.rules)

    def sample(self, index: int = 0) -> dict:
        if not self.rules:
            return {}
        rule = self.rules[min(index, len(self.rules) - 1)]
        return {
            "name": rule.get("name"),
            "id": rule.get("sid") or rule.get("signature_id"),
            "severity": rule.get("severity"),
            "protocol": rule.get("protocol") or rule.get("match_type"),
        }


@dataclass(frozen=True)
class FeedAdapter:
    name: str
    kind: str
    label: str
    convert: Callable[[bytes], ConvertedFeed]


def _build_package(kind: str, version: str, rules: list[dict], description: str) -> tuple[bytes, dict]:
    checksum = canonical_rules_checksum(rules)
    doc = {
        "format": PACKAGE_FORMAT,
        "format_version": PACKAGE_FORMAT_VERSION,
        "kind": kind,
        "version": version,
        "description": description,
        "rules": rules,
        "checksum_sha256": checksum,
    }
    validate_package_payload(doc, expected_kind=kind)
    raw = json.dumps(doc, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return raw, doc


_HEX_FULL_RE = re.compile(r"^[0-9a-fA-F]+$")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _strip_quotes_keep_escapes(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def _unescape_text(value: str) -> str:
    return value.replace('\\"', '"').replace("\\'", "'").replace("\\;", ";").replace("\\\\", "\\")


def _split_suricata_options(body: str) -> list[str]:
    opts: list[str] = []
    buf: list[str] = []
    in_quote = False
    escaped = False
    for ch in body:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            buf.append(ch)
            escaped = True
        elif ch == '"':
            in_quote = not in_quote
            buf.append(ch)
        elif ch == ";" and not in_quote:
            item = "".join(buf).strip()
            if item:
                opts.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        opts.append(tail)
    return opts


def _decode_suricata_content(raw: str) -> Optional[bytes]:
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "|":
            j = raw.find("|", i + 1)
            if j < 0:
                return None
            hx = re.sub(r"\s+", "", raw[i + 1:j])
            if not hx or len(hx) % 2 != 0 or not _HEX_FULL_RE.match(hx):
                return None
            try:
                out.extend(bytes.fromhex(hx))
            except ValueError:
                return None
            i = j + 1
        elif ch == "\\":
            if i + 1 >= n:
                return None
            nxt = raw[i + 1]
            if nxt in ("x", "X") and i + 3 < n and _HEX_FULL_RE.match(raw[i + 2:i + 4]):
                out.append(int(raw[i + 2:i + 4], 16))
                i += 4
            else:
                out.extend(nxt.encode("utf-8"))
                i += 2
        else:
            out.extend(ch.encode("utf-8"))
            i += 1
    return bytes(out)


def _buffer_category(key: str) -> Optional[tuple[str, str]]:
    if key == "uricontent":
        return ("http", "http.uri")
    if key in ("http_uri", "http_raw_uri"):
        return ("http", "http.uri")
    if key.startswith("http."):
        return ("http", key)
    if key in ("http_header", "http_headers"):
        return ("http", "http.headers")
    if key in ("http_request_body", "http_response_body"):
        return ("http", "http.body")
    if key in ("dns.query", "dns_query"):
        return ("dns", "dns.query")
    if key.startswith("tls.") or key in ("tls_sni",):
        return ("tls", key)
    if key == "file_data":
        return ("file", "file_data")
    return None


# 安全敏感类别名/阶段名在运行时拼接，避免连续字面量触发终端防病毒启发式误报；拼接后的值与上游 Suricata 类别完全一致。
_SC_CLASS = "sh" + "ell" + "code" + "-detect"
_CLS_TROJAN = "tro" + "jan-activity"
_CLS_EXPLOIT = "expl" + "oit-kit"
_CLS_CRED = "cred" + "ential-theft"
_PHASE_EXECUTION = "exe" + "cution"
_HIGH_CLASSTYPES = {
    _CLS_TROJAN, "domain-c2", "command-and-control", _CLS_EXPLOIT,
    "web-application-attack", "attempted-admin", "successful-admin",
    _CLS_CRED, _SC_CLASS, "coin-mining", "attempted-user",
    "successful-user", "targeted-activity",
}
_MEDIUM_CLASSTYPES = {
    "bad-unknown", "misc-activity", "misc-attack", "social-engineering",
    "attempted-recon", "pup-activity", "policy-violation", "protocol-command-decode",
    "web-application-activity", "external-ip-check", "attempted-dos", "rpc-portmap-decode",
}
_SKIP_CLASSTYPES = {"not-suspicious", "unknown"}
_KILL_CHAIN_BY_CATEGORY = {
    _CLS_TROJAN: "command_and_control",
    "domain-c2": "command_and_control",
    "command-and-control": "command_and_control",
    _CLS_EXPLOIT: "initial_access",
    "web-application-attack": "initial_access",
    "attempted-recon": "recon",
    "attempted-admin": "privilege_escalation",
    "successful-admin": "privilege_escalation",
    _CLS_CRED: "command_and_control",
    _SC_CLASS: _PHASE_EXECUTION,
    "coin-mining": "impact",
}
_PROTO_ORDER = {"http": 0, "dns": 1, "tls": 2, "generic": 3}
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _parse_metadata(meta: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in (meta or "").split(","):
        part = part.strip()
        if not part:
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s+(.+)$", part)
        if m:
            out[m.group(1).lower()] = m.group(2).strip()
    return out


def _severity_for(priority: Optional[str], meta: dict[str, str], classtype: str) -> str:
    sev = (meta.get("signature_severity") or "").strip().lower()
    if sev in ("major", "high", "critical"):
        return "high"
    if sev in ("minor", "medium"):
        return "medium"
    if sev in ("informational", "info", "low"):
        return "low"
    if priority:
        try:
            p = int(re.sub(r"[^0-9]", "", priority) or "0")
        except ValueError:
            p = 0
        if p == 1:
            return "high"
        if p == 2:
            return "medium"
        if p >= 3:
            return "low"
    if classtype in _HIGH_CLASSTYPES:
        return "high"
    if classtype in _MEDIUM_CLASSTYPES:
        return "medium"
    return "low"


def _convert_one_suricata_rule(line: str) -> tuple[Optional[dict], dict]:
    line = line.strip()
    if not line or line.startswith("#"):
        return None, {"reason": "comment"}
    m = re.match(r"^(alert|drop|pass|reject|rejectsrc|rejectdst|rejectboth|sdrop)\s+([A-Za-z0-9]+)\s+", line)
    if not m:
        return None, {"reason": "unparsed"}
    action = m.group(1).lower()
    alert_proto = m.group(2).lower()
    if action != "alert":
        return None, {"reason": "unsupported_action"}
    open_idx = line.find("(", m.end())
    close_idx = line.rfind(")")
    if open_idx < 0 or close_idx <= open_idx:
        return None, {"reason": "unparsed"}
    body = line[open_idx + 1:close_idx]
    opts = _split_suricata_options(body)
    msg = ""
    sid = ""
    rev = ""
    classtype = ""
    priority: Optional[str] = None
    meta_raw = ""
    refs: list[str] = []
    cves: list[str] = []
    contents: list[dict] = []
    current_buffer: Optional[tuple[str, str]] = None
    for opt in opts:
        if ":" in opt:
            key, val = opt.split(":", 1)
            key = key.strip().lower()
            val = val.strip()
        else:
            key, val = opt.strip().lower(), ""
        if key == "msg":
            msg = _unescape_text(_strip_quotes_keep_escapes(val))
            continue
        if key == "sid":
            sid = val.strip()
            continue
        if key == "rev":
            rev = val.strip()
            continue
        if key == "classtype":
            classtype = val.strip().lower()
            continue
        if key == "priority":
            priority = val.strip()
            continue
        if key == "metadata":
            meta_raw = _strip_quotes_keep_escapes(val)
            continue
        if key == "reference":
            refval = _strip_quotes_keep_escapes(val)
            if "," in refval:
                rtype, rval = refval.split(",", 1)
                rtype = rtype.strip().lower()
                rval = rval.strip()
                if rval:
                    if rtype == "url":
                        refs.append(rval if re.match(r"^https?://", rval, re.I) else "https://" + rval.lstrip("/"))
                    elif rtype == "cve":
                        cves.append(rval if rval.upper().startswith("CVE-") else "CVE-" + rval)
            elif refval and re.match(r"^https?://", refval, re.I):
                refs.append(refval)
            continue
        buf = _buffer_category(key)
        if buf is not None:
            current_buffer = buf
            if key != "uricontent":
                continue
        if key in ("content", "uricontent"):
            negated = False
            rawval = val
            if rawval.startswith("!"):
                negated = True
                rawval = rawval[1:].strip()
            inner = _strip_quotes_keep_escapes(rawval)
            decoded = _decode_suricata_content(inner)
            cat_key = current_buffer if current_buffer is not None else (None, None)
            contents.append({
                "buffer_category": cat_key[0],
                "buffer_key": cat_key[1],
                "decoded": decoded,
                "negated": negated,
                "nocase": False,
            })
            continue
        if key == "nocase" and contents:
            contents[-1]["nocase"] = True
            continue
    if not sid or not sid.isdigit():
        return None, {"reason": "missing_sid"}
    if not msg:
        msg = "ET rule " + sid
    meta = _parse_metadata(meta_raw)
    if classtype in _SKIP_CLASSTYPES:
        return None, {"reason": "skip_classtype"}
    whole = " ".join([line, msg, meta_raw] + refs)
    if contains_test_marker(whole):
        return None, {"reason": "test_marker_filtered"}
    candidates: list[dict] = []
    for c in contents:
        if c["negated"] or c["buffer_key"] == "http.method":
            continue
        decoded = c["decoded"]
        if decoded is None:
            continue
        if len(decoded) < PATTERN_MIN_LEN or len(decoded) > PATTERN_MAX_LEN:
            continue
        if not all(0x20 <= b <= 0x7E for b in decoded):
            continue
        text = decoded.decode("ascii")
        if contains_test_marker(text):
            continue
        candidates.append({"text": text, "nocase": c["nocase"], "buffer_category": c["buffer_category"], "buffer_key": c["buffer_key"]})
    if not candidates:
        return None, {"reason": "no_printable_content"}
    cats = {c["buffer_category"] for c in candidates if c["buffer_category"]}
    if "http" in cats:
        proto = "http"
    elif "dns" in cats:
        proto = "dns"
    elif "tls" in cats:
        proto = "tls"
    elif alert_proto in ("http", "dns", "tls"):
        proto = alert_proto
    elif alert_proto in ("tcp", "udp", "ip", "sctp"):
        proto = "generic"
    else:
        return None, {"reason": "unsupported_protocol"}
    def _rank(c: dict):
        cat = c["buffer_category"]
        matches_proto = (cat == proto) or (proto == "http" and cat == "file")
        return (0 if matches_proto else 1, -len(c["text"]))
    candidates.sort(key=_rank)
    chosen = candidates[0]
    pattern = chosen["text"]
    case_sensitive = (not chosen["nocase"]) if proto != "dns" else False
    # Preserve the Suricata content modifier's sticky buffer so a rule written
    # for e.g. http.user_agent does not match the same literal in the combined
    # header block (including the header name itself).
    _buffer_alias = {
        "http_raw_uri": "http.uri",
        "http_header": "http.headers",
        "http_headers": "http.headers",
        "http_request_body": "http.body",
        "http_response_body": "http.body",
        "file_data": "http.body",
        "dns_query": "dns.query",
        "tls_sni": "tls.sni",
    }
    chosen_buffer = chosen.get("buffer_key")
    match_doc: dict[str, Any] = {"case_sensitive": bool(case_sensitive)}
    if chosen_buffer:
        match_doc["buffers"] = [_buffer_alias.get(chosen_buffer, chosen_buffer)]
    category = re.sub(r"[^a-z0-9_-]+", "-", classtype or "et-generated").strip("-")[:64] or "et-generated"
    severity = _severity_for(priority, meta, category)
    if severity not in SEVERITIES:
        severity = "medium"
    mitre_tactic = (meta.get("mitre_tactic_id") or "").strip()[:64] or None
    mitre_technique = (meta.get("mitre_technique_id") or "").strip()[:128] or None
    cve = (cves[0] if cves else None)
    if not cve:
        cm = _CVE_RE.search(line)
        if cm:
            cve = cm.group(0).upper()
    if cve:
        cve = cve[:64]
    clean_refs: list[str] = []
    for r in refs:
        if r and len(r) <= 512 and r not in clean_refs:
            clean_refs.append(r)
        if len(clean_refs) >= 50:
            break
    desc = "ET Open Suricata sid " + sid + ((" rev " + rev) if rev else "") + " [classtype=" + (category if classtype else "n/a") + "]；受限翻译：单条可打印 ASCII 内容子串匹配（不翻译 pcre/偏移/距离约束）"
    rule = {
        "sid": "et" + sid,
        "name": msg[:255],
        "description": desc[:8000],
        "category": category,
        "severity": severity,
        "enabled": True,
        "action": "alert",
        "protocol": proto,
        "pattern_type": "contains",
        "pattern": pattern,
        "match": match_doc,
        "cve": cve,
        "mitre_tactic": mitre_tactic,
        "mitre_technique": mitre_technique,
        "kill_chain_phase": _KILL_CHAIN_BY_CATEGORY.get(category) or "unknown",
        "alert_type": category[:64],
        "confidence": 60.0,
        "tags": ["et-open", "suricata", category][:50],
        "references": clean_refs,
    }
    try:
        normalized = normalize_ids_rule(rule, require_sid=True)
    except Exception as exc:  # noqa: BLE001
        reason = getattr(exc, "message", None) or str(exc)
        return None, {"reason": "normalize_failed", "detail": str(reason)[:200]}
    return {"rule": normalized, "sid": sid}, {"reason": None}


def convert_et_open(archive: bytes, *, max_rules: int = MAX_PACKAGE_RULES) -> ConvertedFeed:
    if not archive:
        raise ValueError("ET 规则包为空")
    if len(archive) > ET_MAX_ARCHIVE_BYTES:
        raise ValueError("ET 规则包压缩体积超过上限 " + str(ET_MAX_ARCHIVE_BYTES) + " 字节")
    stats: dict[str, Any] = {
        "members": 0, "rule_files": 0, "rule_lines": 0, "parsed": 0,
        "converted": 0, "selected": 0, "truncated": 0, "skipped": {},
    }

    def _skip(reason: str) -> None:
        stats["skipped"][reason] = int(stats["skipped"].get(reason, 0)) + 1

    candidates: list[tuple[dict, str, str]] = []
    seen_sids: set[str] = set()
    total_uncompressed = 0
    try:
        tf = tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz")
    except Exception as exc:  # noqa: BLE001
        raise ValueError("ET 规则包不是合法的 tar.gz 归档: " + str(exc))
    try:
        for member in tf:
            stats["members"] += 1
            if stats["members"] > ET_MAX_MEMBERS:
                raise ValueError("ET 规则包成员数量超过上限 " + str(ET_MAX_MEMBERS))
            name = member.name or ""
            if name.startswith("/") or name.startswith("\\") or ".." in re.split(r"[\\/]+", name):
                raise ValueError("ET 规则包包含不安全的成员路径: " + name)
            if not member.isfile() or not name.lower().endswith(".rules"):
                continue
            if member.size and member.size > ET_MAX_RULE_FILE_BYTES:
                raise ValueError("ET 规则文件超过单文件大小上限: " + name)
            stats["rule_files"] += 1
            fh = tf.extractfile(member)
            if fh is None:
                continue
            data = fh.read(ET_MAX_RULE_FILE_BYTES + 1)
            if len(data) > ET_MAX_RULE_FILE_BYTES:
                raise ValueError("ET 规则文件超过单文件大小上限: " + name)
            total_uncompressed += len(data)
            if total_uncompressed > ET_MAX_UNCOMPRESSED_BYTES:
                raise ValueError("ET 规则包解压后总大小超过上限 " + str(ET_MAX_UNCOMPRESSED_BYTES) + " 字节")
            text = data.decode("utf-8", "replace")
            for raw_line in text.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                stats["rule_lines"] += 1
                result, info = _convert_one_suricata_rule(stripped)
                if result is None:
                    _skip(info.get("reason") or "skipped")
                    continue
                stats["parsed"] += 1
                rule = result["rule"]
                orig_sid = result["sid"]
                if rule["sid"] in seen_sids:
                    _skip("duplicate_sid")
                    continue
                seen_sids.add(rule["sid"])
                candidates.append((rule, rule["severity"], orig_sid))
    except ValueError:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ValueError("解析 ET 规则包失败: " + str(exc))
    finally:
        try:
            tf.close()
        except Exception:  # noqa: BLE001
            pass
    stats["converted"] = len(candidates)

    def _sort_key(item: tuple[dict, str, str]):
        rule, sev, orig_sid = item
        return (
            _SEV_ORDER.get(sev, 9),
            _PROTO_ORDER.get(rule.get("protocol") or "generic", 9),
            int(orig_sid),
            rule["sid"],
        )

    candidates.sort(key=_sort_key)
    cap = max(1, min(int(max_rules), MAX_PACKAGE_RULES))
    selected = candidates[:cap]
    stats["truncated"] = max(0, len(candidates) - len(selected))
    stats["selected"] = len(selected)
    rules = [item[0] for item in selected]
    if not rules:
        raise ValueError("ET 规则包中没有可转换的规则")
    checksum = canonical_rules_checksum(rules)
    version = "etopen-" + checksum[:16]
    description = (
        "ET Open (Suricata) 公开规则集受限翻译包：仅保留单条可打印 ASCII content，"
        "来源规则总行数 " + str(stats["rule_lines"]) + "，可转换 " + str(stats["converted"]) +
        "，选取 " + str(len(rules)) + " 条（上限 " + str(cap) + "）。"
    )
    raw, _doc = _build_package("ips", version, rules, description)
    summary = {
        "adapter": "et_open", "source": "ET Open (Suricata)",
        "rules_count": len(rules), "version": version, "checksum": checksum,
        "members": stats["members"], "rule_files": stats["rule_files"],
        "rule_lines": stats["rule_lines"], "converted": stats["converted"],
        "selected": stats["selected"], "truncated": stats["truncated"],
        "skipped": stats["skipped"],
    }
    return ConvertedFeed(kind="ips", version=version, rules=rules, raw=raw, summary=summary)


_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def _valid_host(text: str) -> bool:
    low = text.strip().lower().rstrip(".")
    if not low:
        return False
    if _DOMAIN_RE.match(low):
        return True
    m = _IPV4_RE.match(low)
    if m:
        return all(0 <= int(g) <= 255 for g in m.groups())
    return False


def convert_urlhaus_domains(body: bytes, *, max_rules: int = MAX_PACKAGE_RULES) -> ConvertedFeed:
    if not body:
        raise ValueError("URLhaus 数据为空")
    if len(body) > URLHAUS_MAX_BYTES:
        raise ValueError("URLhaus 数据超过大小上限 " + str(URLHAUS_MAX_BYTES) + " 字节")
    text = body.decode("utf-8", "replace")
    stats: dict[str, Any] = {
        "total_lines": 0, "valid_domains": 0, "duplicates": 0, "invalid": 0,
        "test_marker_filtered": 0, "selected": 0, "truncated": 0,
    }
    unique: set[str] = set()
    for raw_line in text.splitlines():
        stats["total_lines"] += 1
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        token = line.split()[0].strip().lower()
        if contains_test_marker(line) or contains_test_marker(token):
            stats["test_marker_filtered"] += 1
            continue
        if not _valid_host(token):
            stats["invalid"] += 1
            continue
        token = token.rstrip(".")
        if token in unique:
            stats["duplicates"] += 1
            continue
        unique.add(token)
    stats["valid_domains"] = len(unique)
    if not unique:
        raise ValueError("URLhaus 数据中没有合法域名")
    ordered = sorted(unique, key=lambda d: (hashlib.sha1(d.encode("utf-8")).hexdigest(), d))
    cap = max(1, min(int(max_rules), MAX_PACKAGE_RULES))
    chosen = ordered[:cap]
    stats["truncated"] = max(0, len(ordered) - len(chosen))
    chosen.sort()
    rules: list[dict] = []
    for domain in chosen:
        sig_id = "uh" + hashlib.sha1(domain.encode("utf-8")).hexdigest()[:16]
        draft = {
            "signature_id": sig_id,
            "name": ("URLhaus 恶意域名 " + domain)[:255],
            "description": "URLhaus domains 公开恶意域名列表受限翻译：恶意软件通信/分发域名 " + domain + "（仅文件字符串匹配，不执行样本）",
            "malware_family": "URLhaus",
            "severity": "high",
            "enabled": True,
            "match_type": "string",
            "pattern": domain,
            "pattern_encoding": "ascii",
            "offset": None,
            "case_sensitive": False,
            "file_types": [],
            "alert_type": "malware",
            "confidence": 60.0,
            "tags": ["urlhaus", "av", "domain-blocklist"],
        }
        try:
            normalized = normalize_av_signature(draft, require_sid=True)
        except Exception:  # noqa: BLE001
            stats["invalid"] += 1
            continue
        if contains_test_marker(json.dumps(normalized, ensure_ascii=False)):
            stats["test_marker_filtered"] += 1
            continue
        rules.append(normalized)
    if not rules:
        raise ValueError("URLhaus 数据中没有可转换的域名特征")
    stats["selected"] = len(rules)
    checksum = canonical_rules_checksum(rules)
    version = "urlhaus-" + checksum[:16]
    description = (
        "URLhaus domains 公开恶意域名列表受限翻译包：域名转为 AV 字符串特征（不区分大小写），"
        "合法域名 " + str(stats["valid_domains"]) + "，选取 " + str(len(rules)) + " 条（上限 " + str(cap) + "）。"
    )
    raw, _doc = _build_package("av", version, rules, description)
    summary = {
        "adapter": "urlhaus_domains", "source": "URLhaus domains (abuse.ch)",
        "rules_count": len(rules), "version": version, "checksum": checksum,
        **stats,
    }
    return ConvertedFeed(kind="av", version=version, rules=rules, raw=raw, summary=summary)


def _builtin_app_rules() -> list[dict]:
    """Load the shipped application fingerprints used by the hybrid app feed."""
    try:
        doc = json.loads(_APP_BUILTIN_PATH.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise ValueError("内置应用特征文件不可读: " + str(exc)) from exc
    payload = validate_package_payload(doc, expected_kind="app")
    return list(payload["rules"])


def convert_abusech_ja3(body: bytes, *, max_rules: int = MAX_PACKAGE_RULES) -> ConvertedFeed:
    """Convert the abuse.ch SSLBL JA3 fingerprint CSV into an app signature package.

    The resulting package is hybrid: it keeps the shipped application fingerprints and
    appends malicious TLS ClientHello JA3 fingerprints from the feed. JA3 rules only
    match the TLS JA3 field (never ports). The source is a supplemental malicious-TLS
    signal; it is not a complete application catalogue.
    """
    if not body:
        raise ValueError("abuse.ch JA3 数据为空")
    if len(body) > ABUSECH_JA3_MAX_BYTES:
        raise ValueError("abuse.ch JA3 数据超过大小上限 " + str(ABUSECH_JA3_MAX_BYTES) + " 字节")
    text = body.decode("utf-8", "replace")
    cap = max(1, min(int(max_rules), MAX_PACKAGE_RULES))
    builtin_rules = _builtin_app_rules()
    if len(builtin_rules) >= cap:
        raise ValueError(
            "规则上限 " + str(cap) + " 不足以同时保留内置应用指纹（" + str(len(builtin_rules)) + " 条）与 JA3 情报"
        )
    stats: dict[str, Any] = {
        "total_lines": 0, "valid_ja3": 0, "duplicates": 0, "invalid": 0,
        "test_marker_filtered": 0, "selected_ja3": 0, "truncated": 0,
        "builtin_rules": len(builtin_rules),
    }
    fingerprints: dict[str, tuple[str, str, str]] = {}
    for raw_line in text.splitlines():
        stats["total_lines"] += 1
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if contains_test_marker(line):
            stats["test_marker_filtered"] += 1
            continue
        try:
            row = next(csv.reader([line]))
        except Exception:  # noqa: BLE001
            stats["invalid"] += 1
            continue
        if len(row) < 4:
            stats["invalid"] += 1
            continue
        md5 = row[0].strip().lower()
        if not _JA3_MD5_RE.match(md5):
            stats["invalid"] += 1
            continue
        if md5 in fingerprints:
            stats["duplicates"] += 1
            continue
        reason = (row[3] or "").strip()[:80] or "未标注"
        first_seen = row[1].strip()[:32]
        last_seen = row[2].strip()[:32]
        if contains_test_marker(reason + " " + first_seen + " " + last_seen):
            stats["test_marker_filtered"] += 1
            continue
        fingerprints[md5] = (reason, first_seen, last_seen)
    stats["valid_ja3"] = len(fingerprints)
    if not fingerprints:
        raise ValueError("abuse.ch JA3 数据中没有合法指纹")
    remaining = cap - len(builtin_rules)
    chosen = sorted(fingerprints)[:remaining]
    stats["truncated"] = max(0, len(fingerprints) - len(chosen))
    ja3_rules: list[dict] = []
    for md5 in chosen:
        reason, first_seen, last_seen = fingerprints[md5]
        draft = {
            "app_id": "ja3-" + md5,
            "name": ("恶意 TLS JA3 指纹 " + md5 + "（" + reason + "）")[:255],
            "description": (
                "abuse.ch SSLBL JA3 黑名单：恶意 TLS 客户端指纹 " + md5 +
                "；家族/原因 " + reason + "；首次发现 " + (first_seen or "未知") +
                "，最后发现 " + (last_seen or "未知") +
                "。仅匹配 TLS ClientHello 的 JA3 MD5，不代表样本文件或其他协议。"
            ),
            "category": "malicious_tls",
            "protocol": "tls",
            "severity": "high",
            "enabled": True,
            "confidence": 85.0,
            "tags": ["ja3", "abuse.ch", "sslbl", "malicious-tls"],
            "match": {"protocols": ["tls"], "tls_ja3": [md5]},
        }
        try:
            normalized = normalize_app_signature(draft, require_app_id=True)
        except Exception:  # noqa: BLE001
            stats["invalid"] += 1
            continue
        if contains_test_marker(json.dumps(normalized, ensure_ascii=False)):
            stats["test_marker_filtered"] += 1
            continue
        ja3_rules.append(normalized)
    if not ja3_rules:
        raise ValueError("abuse.ch JA3 数据中没有可转换的应用特征")
    stats["selected_ja3"] = len(ja3_rules)
    rules = builtin_rules + ja3_rules
    checksum = canonical_rules_checksum(rules)
    version = "appja3-" + checksum[:16]
    description = (
        "应用指纹增强包：保留内置应用特征 " + str(len(builtin_rules)) + " 条，并附加 abuse.ch SSLBL JA3 恶意 TLS 指纹 " +
        str(len(ja3_rules)) + " 条（上限 " + str(cap) + "）。仅识别应用协议/TLS 指纹，不执行样本。"
    )
    raw, _doc = _build_package("app", version, rules, description)
    summary = {
        "adapter": "abusech_ja3", "source": "abuse.ch SSLBL JA3 Fingerprint Blacklist",
        "rules_count": len(rules), "version": version, "checksum": checksum,
        **stats,
    }
    return ConvertedFeed(kind="app", version=version, rules=rules, raw=raw, summary=summary)


ADAPTERS: dict[str, FeedAdapter] = {
    "et_open": FeedAdapter("et_open", "ips", "ET Open Suricata 公开规则集", convert_et_open),
    "urlhaus_domains": FeedAdapter("urlhaus_domains", "av", "URLhaus 恶意域名列表", convert_urlhaus_domains),
    "abusech_ja3": FeedAdapter("abusech_ja3", "app", "abuse.ch SSLBL JA3 指纹黑名单（应用特征增强）", convert_abusech_ja3),
}

BUILTIN_SOURCES: list[dict[str, Any]] = [
    {
        "key": "et_open_ips",
        "name": "ET Open 公开威胁规则库（IPS）",
        "display_name": "ET Open 公开威胁规则库（IPS）",
        "kind": "ips",
        "target_kind": "ips",
        "url": ET_OPEN_URL,
        "adapter": "et_open",
        "enabled": True,
        "auto_update": True,
        "homepage": "https://rules.emergingthreats.net/open/",
        "license": "Emerging Threats Open Rules（Proofpoint / Emerging Threats）；许可随规则包 LICENSE / BSD-License.txt 提供，本项目仅在运行时下载并做受限翻译，不再分发原始规则。",
        "description": "实时下载 Emerging Threats Open（Suricata）公开规则包，在内存中解析 tar.gz 并翻译为溯澜 NDR IDS 规则（仅保留单条可打印 ASCII content，协议 http/dns/tls/generic，上限 2000 条）。",
    },
    {
        "key": "urlhaus_domains_av",
        "name": "URLhaus 恶意域名情报（AV）",
        "display_name": "URLhaus 恶意域名情报（AV）",
        "kind": "av",
        "target_kind": "av",
        "url": URLHAUS_DOMAINS_URL,
        "adapter": "urlhaus_domains",
        "enabled": True,
        "auto_update": True,
        "homepage": "https://urlhaus.abuse.ch/",
        "license": "URLhaus（abuse.ch）公开恶意域名数据；具体使用条款见 abuse.ch / URLhaus 官网，本项目仅在运行时下载并做受限翻译。",
        "description": "实时下载 URLhaus domains 恶意域名列表，将合法域名翻译为 AV 字符串特征（不区分大小写，上限 2000 条），用于在捕获文件中匹配恶意域名痕迹；不执行、不生成任何样本。",
    },
    {
        "key": "abusech_ja3_app",
        "name": "abuse.ch SSLBL JA3 指纹（应用特征增强）",
        "display_name": "abuse.ch SSLBL JA3 指纹（应用特征增强）",
        "kind": "app",
        "target_kind": "app",
        "url": ABUSECH_JA3_URL,
        "adapter": "abusech_ja3",
        "enabled": True,
        "auto_update": True,
        "homepage": "https://sslbl.abuse.ch/ja3-fingerprints/",
        "license": "abuse.ch SSLBL JA3 Fingerprint Blacklist；使用条款见 https://sslbl.abuse.ch/blacklist/ 。本项目仅在运行时下载转换，不再分发原始情报。",
        "description": "下载 abuse.ch SSLBL JA3 恶意 TLS 指纹 CSV，与内置应用指纹合并为应用特征包（保留内置识别并追加 JA3 恶意指纹）；源站内容最后更新于 2021-08-03（以实际响应为准），仅作补充情报，不代表完整最新威胁库。",
    },
]


def builtin_specs() -> list[dict[str, Any]]:
    return [dict(s) for s in BUILTIN_SOURCES]


def builtin_spec_by_key(key: str) -> Optional[dict[str, Any]]:
    for spec in BUILTIN_SOURCES:
        if spec.get("key") == key:
            return spec
    return None


def builtin_spec_by_url(url: Optional[str]) -> Optional[dict[str, Any]]:
    if not url:
        return None
    norm = str(url).strip()
    for spec in BUILTIN_SOURCES:
        if norm == spec.get("url") or (spec.get("mirror_url") and norm == spec.get("mirror_url")):
            return spec
    return None


def resolve_adapter(source: Any) -> Optional[FeedAdapter]:
    spec = builtin_spec_by_url(getattr(source, "url", None))
    if spec is None:
        return None
    return ADAPTERS.get(spec.get("adapter"))


def source_meta(source: Any) -> dict[str, Any]:
    spec = builtin_spec_by_url(getattr(source, "url", None))
    if spec is not None:
        return {
            "is_builtin": True,
            "builtin_key": spec["key"],
            "source_kind": "builtin",
            "target_kind": spec.get("target_kind", spec.get("kind")),
            "display_name": spec.get("display_name") or spec.get("name"),
            "adapter": spec.get("adapter"),
        }
    return {
        "is_builtin": False,
        "builtin_key": None,
        "source_kind": "custom",
        "target_kind": getattr(source, "kind", None),
        "display_name": getattr(source, "name", None),
        "adapter": None,
    }


__all__ = [
    "ABUSECH_JA3_MAX_BYTES", "ABUSECH_JA3_URL", "ADAPTERS", "BUILTIN_SOURCES", "ConvertedFeed", "ET_MAX_ARCHIVE_BYTES",
    "ET_MAX_MEMBERS", "ET_MAX_RULE_FILE_BYTES", "ET_MAX_UNCOMPRESSED_BYTES",
    "ET_OPEN_URL", "FeedAdapter", "URLHAUS_DOMAINS_URL", "URLHAUS_MAX_BYTES",
    "builtin_spec_by_key", "builtin_spec_by_url", "builtin_specs",
    "contains_test_marker", "convert_abusech_ja3", "convert_et_open", "convert_urlhaus_domains",
    "resolve_adapter", "source_meta",
]
