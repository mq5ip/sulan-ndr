"""t23: independent legacy oracle for case-sensitive prepared IDS literals."""
from __future__ import annotations

import random
import re
from types import SimpleNamespace

import pytest

from app.domains.detection import ids_engine


def _s(value):
    return "" if value is None else str(value)


def _snippet(text, start, end, limit=500):
    """Independent copy of the legacy evidence-window arithmetic."""
    if len(text) <= limit:
        return text
    pad = max(0, (limit - (end - start)) // 2)
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    out = text[lo:hi]
    if lo > 0:
        out = "..." + out
    if hi < len(text):
        out = out + "..."
    return out[:limit]


def _oracle_scan(rules, parts):
    """Legacy semantics written independently from the prepared matcher."""
    prefixes = {"http": ("http.",), "dns": ("dns.",), "tls": ("tls.",),
                "generic": ("generic.",), "any": ("generic.", "dns.", "tls.")}
    hits = []
    for rule in rules:
        if rule is None or getattr(rule, "enabled", True) is False:
            continue
        protocol = _s(getattr(rule, "protocol", "http")).lower() or "http"
        if protocol not in prefixes:
            continue
        pattern = _s(getattr(rule, "pattern", ""))
        if not pattern:
            continue
        m = getattr(rule, "match", None) or {}
        if not isinstance(m, dict):
            m = {}
        cs = bool(m.get("case_sensitive", False))
        ptype = _s(getattr(rule, "pattern_type", "contains")).lower() or "contains"
        direction = _s(m.get("direction") or "both").lower()
        direction = direction if direction in ("request", "response") else None
        matched = None
        for part in parts:
            if not part.field.startswith(prefixes[protocol]):
                continue
            if direction is not None and part.side not in ("both", direction):
                continue
            text = part.text or ""
            if not text:
                continue
            hit = None
            if ptype == "regex":
                found = re.search(pattern, text, 0 if cs else re.IGNORECASE)
                if found:
                    hit = _snippet(text, found.start(), found.end())
            else:
                pat = pattern if cs else pattern.lower()
                hay = text if cs else text.lower()
                if ptype == "exact":
                    if hay.strip() == pat.strip():
                        hit = text[:500]
                elif ptype == "prefix":
                    if hay.startswith(pat):
                        hit = text[:500]
                elif ptype == "suffix":
                    if hay.endswith(pat):
                        hit = text[-500:]
                else:
                    at = hay.find(pat)
                    if at >= 0:
                        hit = _snippet(text, at, at + len(pat))
            if hit is not None:
                matched = (rule.sid, part.field, part.side, hit)
                break
        if matched is not None:
            hits.append(matched)
    return hits


def _actual(rules, ctx):
    return [(m.rule.sid, m.field, m.side, m.matched_value)
            for m in ids_engine.scan_rules(rules, ctx)]


def _rule(sid, protocol, ptype, pattern, cs, direction=None):
    match = {"case_sensitive": cs}
    if direction is not None:
        match["direction"] = direction
    return SimpleNamespace(sid=sid, protocol=protocol, pattern_type=ptype,
                           pattern=pattern, match=match, enabled=True, is_builtin=False)


def _ctx(parts):
    return ids_engine.ScanContext(parts=[ids_engine.Part(field, side, text)
                                          for field, side, text in parts])


def test_t13_concrete_case_sensitive_literals_match_legacy_oracle():
    # QA0359 / QA0319: literal case-sensitive needles must hit original casing.
    for sid, pattern, text, expected in [
        ("QA0359", "STRASSE", "x STRASSE payload", True),
        ("QA0319", "KE", "MAKE", True),
    ]:
        rule = _rule(sid, "generic", "contains", pattern, True)
        ctx = _ctx([("generic.payload", "both", text)])
        assert _actual([rule], ctx) == _oracle_scan([rule], ctx.parts)
        assert bool(_actual([rule], ctx)) is expected
    # QA0345: lowercase st must NOT match uppercase original when cs=True.
    rule = _rule("QA0345", "generic", "contains", "st", True)
    ctx = _ctx([("generic.payload", "both", "STRASSE")])
    assert _actual([rule], ctx) == [] == _oracle_scan([rule], ctx.parts)
    # Same two strings with cs=False demonstrate the intended contrast.
    assert _actual([_rule("lower-hit", "generic", "contains", "st", False)], ctx)
    assert _actual([_rule("lower-casefold-hit", "generic", "contains", "strasse", False)], ctx)
    assert not _actual([_rule("lower-miss", "generic", "contains", "absent", False)], ctx)


@pytest.mark.parametrize("ptype", ["contains", "exact", "prefix", "suffix"])
@pytest.mark.parametrize("cs", [True, False])
def test_literal_family_case_matrix_and_snippets(ptype, cs):
    pattern = "AbC"
    probe_texts = ["xxAbCyy", "xxabcyy", "AbC", "AbCd", "xxAbC",
                   "  AbC  ", "  abc  ", "prefix-" + "q" * 650 + "AbC" + "r" * 30]
    rules = [_rule("matrix", "generic", ptype, pattern, cs)]
    for text in probe_texts:
        ctx = _ctx([("generic.payload", "both", text)])
        assert _actual(rules, ctx) == _oracle_scan(rules, ctx.parts), (ptype, cs, text)
    lower_rules = [_rule("matrix", "generic", ptype, pattern.lower(), cs)]
    for text in probe_texts:
        ctx = _ctx([("generic.payload", "both", text)])
        assert _actual(lower_rules, ctx) == _oracle_scan(lower_rules, ctx.parts), (ptype, cs, text)


def test_regex_case_semantics_unchanged():
    for cs in (True, False):
        for text in ["prefix Token=ABC suffix", "prefix token=abc suffix", "Token=aBc"]:
            rule = _rule("regex", "generic", "regex", "Token=[A-Z]+", cs)
            ctx = _ctx([("generic.payload", "both", text)])
            assert _actual([rule], ctx) == _oracle_scan([rule], ctx.parts), (cs, text)


def test_deterministic_fuzz_equals_independent_legacy_oracle():
    rng = random.Random(23005121)
    alphabet = "aAbBkKeEsStT _-./:ÄäİıßΣσ" 
    ptypes = ["contains", "exact", "prefix", "suffix"]
    protocols = ["http", "dns", "tls", "generic", "any"]
    fields = {
        "http": ["http.request.path", "http.response.body", "http.request.headers"],
        "dns": ["dns.qname", "dns.answer"],
        "tls": ["tls.sni", "tls.certificate.subject"],
        "generic": ["generic.payload"],
        "any": ["generic.payload", "dns.qname", "tls.sni"],
    }
    compared = 0
    for batch in range(500):
        parts = []
        for j in range(rng.randint(1, 4)):
            protocol = rng.choice(protocols)
            field = rng.choice(fields[protocol])
            side = rng.choice(["request", "response", "both"])
            length = rng.choice([0, rng.randint(1, 24), rng.randint(480, 760)])
            text = "".join(rng.choice(alphabet) for _ in range(length))
            if rng.random() < 0.15:
                # Seed the actual needle in mixed case to guarantee some hits.
                text = text[:20] + "AbC" + text[23:]
            parts.append(ids_engine.Part(field, side, text))
        ctx = ids_engine.ScanContext(parts=parts)
        rules = []
        for i in range(rng.randint(1, 8)):
            protocol = rng.choice(protocols)
            ptype = rng.choice(ptypes)
            length = rng.randint(1, 6)
            pattern = "".join(rng.choice(alphabet) for _ in range(length))
            if rng.random() < 0.1:
                pattern = "AbC"
            direction = rng.choice([None, None, "request", "response"])
            rules.append(_rule("fuzz-%d-%d" % (batch, i), protocol, ptype, pattern,
                               rng.choice([True, False]), direction))
        expected = _oracle_scan(rules, parts)
        got = _actual(rules, ctx)
        assert got == expected, {"batch": batch, "rules": rules, "parts": parts}
        compared += len(rules)
    assert compared >= 2000


def test_duplicate_contains_patterns_share_scan_result_and_keep_rule_order():
    # t57: the per-flow result cache must fan a shared literal out to every
    # matching rule in original rule order, without merging case/direction
    # variants that can have different outcomes.
    parts = [
        ("generic.payload", "request", "prefix NEEDLE suffix"),
        ("generic.other", "response", "prefix needle suffix"),
    ]
    ctx = _ctx(parts)
    rules = [
        _rule("dup-1", "generic", "contains", "NEEDLE", True),
        _rule("miss-1", "generic", "contains", "absent", False),
        _rule("dup-2", "generic", "contains", "NEEDLE", True, direction="request"),
        _rule("dup-3", "generic", "contains", "NEEDLE", False),
        _rule("miss-2", "generic", "contains", "absent", False),
        _rule("dup-4", "generic", "contains", "needle", False, direction="response"),
        _rule("dup-5", "generic", "contains", "NEEDLE", False, direction="response"),
    ]
    expected = _oracle_scan(rules, ctx.parts)
    got = _actual(rules, ctx)
    assert got == expected
    assert [hit[0] for hit in got] == ["dup-1", "dup-2", "dup-3", "dup-4", "dup-5"]

