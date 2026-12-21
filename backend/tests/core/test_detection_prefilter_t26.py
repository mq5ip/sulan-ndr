"""t26: required-literal prefilter and bounded regex caches keep IDS semantics."""
from __future__ import annotations

from collections import OrderedDict
import random
import re
from types import SimpleNamespace

import pytest

from app.domains.detection import ids_engine


def _snippet(text, start, end, limit=500):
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


def _oracle_regex(rules, ctx):
    """Independent per-part legacy search; deliberately not using ids_engine."""
    prefixes = {"http": ("http.",), "dns": ("dns.",), "tls": ("tls.",),
                "generic": ("generic.",), "any": ("generic.", "dns.", "tls.")}
    hits = []
    for rule in rules:
        if getattr(rule, "enabled", True) is False:
            continue
        protocol = str(getattr(rule, "protocol", "http")).lower() or "http"
        if protocol not in prefixes:
            continue
        direction = str((getattr(rule, "match", None) or {}).get("direction") or "both").lower()
        cs = bool((rule.match or {}).get("case_sensitive", False))
        for part in ctx.parts:
            if not part.field.startswith(prefixes[protocol]):
                continue
            if direction in ("request", "response") and part.side not in ("both", direction):
                continue
            text = part.text or ""
            if not text:
                continue
            hit = re.search(rule.pattern, text, 0 if cs else re.IGNORECASE)
            if hit is not None:
                hits.append((rule.sid, part.field, part.side,
                             _snippet(text, hit.start(), hit.end())))
                break
    return hits


def _actual(rules, ctx):
    return [(m.rule.sid, m.field, m.side, m.matched_value)
            for m in ids_engine.scan_rules(rules, ctx)]


def _regex_rule(pattern, cs=False, sid="t26", protocol="generic", direction=None):
    match = {"case_sensitive": cs}
    if direction is not None:
        match["direction"] = direction
    return SimpleNamespace(sid=sid, protocol=protocol, pattern_type="regex",
                           pattern=pattern, match=match, enabled=True,
                           is_builtin=True)


def _ctx(parts):
    return ids_engine.ScanContext(parts=[ids_engine.Part(f, s, t) for f, s, t in parts])


def _gate_holds(pattern, text, cs=False):
    """If a regex matches, at least one extracted required literal must occur."""
    flags = 0 if cs else re.IGNORECASE
    if re.search(pattern, text, flags) is None:
        return True
    literals = ids_engine._regex_literals(pattern)
    aliases = str.maketrans({"\u0130": "I", "\u0131": "I", "\u017f": "S", "\u212a": "K"})
    folded = text.translate(aliases).lower()
    return not literals or any(lit in folded for lit in literals)


@pytest.mark.parametrize("pattern,expected", [
    (r"union\s+select", ("select", "union")),
    (r"ab?c", ("a", "c")),
    (r"(?:foo|bar)?baz", ("baz",)),
    (r"^abc$", ("abc",)),
    (r"(?:abc|de)", ("abc", "de")),
    (r"(?i:AbC)dEf", ("abc", "def")),
    (r"foo\b", ("foo",)),
    (r"[a-z]+", ()),
    (r"(?:foo|)", ()),
    (r"foo\Abar", ("bar", "foo")),
    (r"(?<=x)foo", ("foo",)),
    ("[", ()),
])
def test_literal_extraction_is_conservative_for_curated_regexes(pattern, expected):
    assert ids_engine._regex_literals(pattern) == expected
    # Any skippable necessary literal must be lower-case ASCII; empty = fail open.
    assert all(lit and lit.isascii() and lit == lit.lower() for lit in expected)


@pytest.mark.parametrize("cs", [True, False])
def test_unicode_regex_ignorecase_equivalents_never_skipped(cs):
    # U+0131 dotless i and U+212A Kelvin K are equivalent under re.IGNORECASE.
    rule = _regex_rule("ik", cs=cs)
    for text in ["\u0131\u212a", "\u0130\u212a", "IK", "ik", "x\u0131k"]:
        ctx = _ctx([("generic.payload", "both", text)])
        got, expected = _actual([rule], ctx), _oracle_regex([rule], ctx)
        assert got == expected, (cs, text, got, expected)
        assert _gate_holds(rule.pattern, text, cs)
    ci = _ctx([("generic.payload", "both", "\u0131\u212a")])
    assert bool(_actual([_regex_rule("ik", cs=False)], ci)) is True
    # s/S:<long s>, k/K:<Kelvin>, i/I:<dotted/dotless i> (casefold + U+0131).
    for pattern, text in [("s", "\u017f"), ("k", "\u212a"), ("i", "\u0130"),
                          ("i", "\u0131"), ("str", "\u017ftr")]:
        assert _gate_holds(pattern, text, False)
        ctx = _ctx([("generic.payload", "both", text)])
        assert _actual([_regex_rule(pattern)], ctx) == _oracle_regex([_regex_rule(pattern)], ctx)


@pytest.mark.parametrize("cs", [True, False])
def test_joined_search_boundaries_and_evidence_are_equivalent(cs):
    parts = [("http.request.path", "request", "xxabcdefyy"),
             ("http.request.headers", "request", "abcXXX"),
             ("http.response.body", "response", "YYYdef"),
             ("http.response.body", "response", "abc\nxyz"),
             ("http.request.headers", "request", "endc"),
             ("http.response.body", "response", "dstart")]
    for pattern in [r"abc(?:def|xyz)", r"abc.def", r"(?s)abc.def", r"abc\ndef",
                    r"c\nd", r"c\ndstart", r"^abc", r"abc$", r"\Aabc", r"def\z",
                    r"(?<=abc)def", r"(?<!abc)def", r"(?=abc)abc", r"(?!abc)abc",
                    r"\babc\b", r"\Babc", r"endc\nd", r"abc.*?def",
                    r"(?ms)^abc.*?def$", r"[^x]{20}", r"", r"a|def", r"foo"]:
        if pattern == "":
            continue
        rule = _regex_rule(pattern, cs=cs, protocol="http")
        ctx = _ctx(parts)
        got, expected = _actual([rule], ctx), _oracle_regex([rule], ctx)
        assert got == expected, (cs, pattern, got, expected)
        for part in ctx.parts:
            assert _gate_holds(pattern, part.text, cs), (pattern, part.text)


@pytest.mark.parametrize("pattern", [r"abc", r"cdef", r"a.*f", r"xyz", r"abc\nxyz"])
@pytest.mark.parametrize("cs", [True, False])
def test_long_part_snippet_uses_local_match_coordinates(pattern, cs):
    text = "Q" * 800 + ("abc\nxyz" if "\\n" in pattern else "abcdef") + "R" * 800
    rule = _regex_rule(pattern, cs=cs, protocol="http")
    ctx = _ctx([("http.response.body", "response", text)])
    got, expected = _actual([rule], ctx), _oracle_regex([rule], ctx)
    assert got == expected
    if re.search(pattern, text, 0 if cs else re.IGNORECASE):
        assert got and got[0][3] != text


def test_bounded_lru_caches_keep_semantics_and_evict_only_lru(monkeypatch):
    compiled = OrderedDict()
    literals = OrderedDict()
    monkeypatch.setattr(ids_engine, "_REGEX_CACHE_MAX", 3)
    monkeypatch.setattr(ids_engine, "_REGEX_CACHE", compiled)
    monkeypatch.setattr(ids_engine, "_REGEX_LITERAL_CACHE", literals)
    a = ids_engine._compile("abc", True)
    b = ids_engine._compile("def", True)
    c = ids_engine._compile("ghi", True)
    assert a is not None and b is not None and c is not None
    assert len(compiled) == 3
    assert ids_engine._compile("abc", True) is a  # touch: abc becomes newest
    d = ids_engine._compile("jkl", True)
    assert list(compiled) == [("ghi", True), ("abc", True), ("jkl", True)]
    assert ("def", True) not in compiled  # only LRU evicted
    recompiled = ids_engine._compile("def", True)
    assert recompiled is not None and recompiled.pattern == "def"
    assert ("def", True) in compiled and ("ghi", True) not in compiled
    ids_engine._compile("abc", False)  # case mode is part of the key
    assert ("abc", False) in compiled
    assert bool(compiled[("abc", False)].flags & re.IGNORECASE)
    assert not (a.flags & re.IGNORECASE)
    assert ("abc", True) not in compiled  # only the old variant was evicted
    assert ids_engine._compile("[", True) is None
    first = ids_engine._regex_literals("union select")
    ids_engine._regex_literals("foo bar")
    ids_engine._regex_literals("alpha beta")
    assert first == ids_engine._regex_literals("union select")  # touch
    assert set(literals) == {"union select", "foo bar", "alpha beta"}
    ids_engine._regex_literals("needle hay")
    assert "foo bar" not in literals
    assert set(literals) == {"alpha beta", "union select", "needle hay"}
    assert ids_engine._regex_literals("union select") == first
    assert len(literals) == 3
    assert ids_engine._regex_literals("[") == ()


def test_prepared_projection_follows_next_batch_rule_changes():
    rule = _regex_rule("foo", sid="dynamic")
    ctx_foo = _ctx([("generic.payload", "both", "xxfoo")])
    ctx_bar = _ctx([("generic.payload", "both", "xxbar")])
    assert len(ids_engine.scan_rules([rule], ctx_foo)) == 1
    rule.pattern = "bar"
    assert ids_engine.scan_rules([rule], ctx_foo) == []
    assert len(ids_engine.scan_rules([rule], ctx_bar)) == 1
    rule.enabled = False
    assert ids_engine.scan_rules([rule], ctx_bar) == []


def test_deterministic_regex_fuzz_matches_independent_legacy_oracle():
    rng = random.Random(261219)
    atoms = ["a", "b", "i", "k", "s", "ab", "foo", "bar", "baz", "1", "\\d", "\\w",
             "\\s", ".", "[ab]", "[^a]", "[a-z]", "\\n", "\\.", "\\b", "\\B",
             "\u0131", "\u0130", "\u212a", "\u017f", "\u0131k", "fo", "ba"]

    def gen(depth=0):
        atom = rng.choice(atoms)
        if depth >= 2:
            return atom
        kind = rng.randrange(13)
        if kind == 0:
            return "(?:" + gen(depth + 1) + "|" + gen(depth + 1) + ")"
        if kind == 1:
            return "(?:" + gen(depth + 1) + ")?"
        if kind == 2:
            return "(?:" + gen(depth + 1) + ")+"
        if kind == 3:
            return "(?:" + gen(depth + 1) + "){1,2}"
        if kind == 4:
            return "(?=" + gen(depth + 1) + ")" + gen(depth + 1)
        if kind == 5:
            return "(?!" + gen(depth + 1) + ")" + gen(depth + 1)
        if kind == 6:
            return "(?<=" + rng.choice(["a", "ab", "fo", "\\u0131"]) + ")" + gen(depth + 1)
        if kind == 7:
            return "(?i:" + gen(depth + 1) + ")"
        if kind == 8:
            return "(?s:" + gen(depth + 1) + ")"
        if kind == 9:
            return gen(depth + 1) + rng.choice(["ABC", "XYZ", "def", "qux"])
        if kind == 10:
            return "(?:" + gen(depth + 1) + gen(depth + 1) + ")"
        return atom

    compiled = 0
    compared = 0
    hits = 0
    for batch in range(360):
        pattern = gen()
        if rng.random() < 0.25:
            pattern = rng.choice(["^", "\\A"]) + pattern
        if rng.random() < 0.25:
            pattern = pattern + rng.choice(["$", "\\Z"])
        try:
            re.compile(pattern)
        except re.error:
            continue  # generated invalid regex (e.g. variable-width lookbehind)
        compiled += 1
        cs = bool(rng.getrandbits(1))
        protocol = rng.choice(["http", "dns", "tls", "generic", "any"])
        direction = rng.choice([None, "request", "response"])
        rule = _regex_rule(pattern, cs, "fuzz-%d" % batch, protocol, direction)
        fields = {"http": ["http.request.path", "http.response.body"],
                  "dns": ["dns.qname", "dns.answer"],
                  "tls": ["tls.sni", "tls.certificate.subject"],
                  "generic": ["generic.payload"],
                  "any": ["generic.payload", "dns.qname", "tls.sni"]}
        for probe in range(14):
            parts = []
            for _ in range(rng.randint(1, 5)):
                text = "".join(rng.choice(["abc", "foo", "bar", "baz", "xyz", "def",
                                          "\u0131", "\u0130", "\u212a", "\u017f", "AB",
                                          "ab", "k", "s", "i", " ", "\n", ".", "1", "\u00df"])
                                 for _ in range(rng.randint(0, 5)))
                protocol_part = rng.choice(["http", "dns", "tls", "generic"])
                if protocol == "any" and protocol_part == "generic" and rng.random() < 0.3:
                    protocol_part = rng.choice(["dns", "tls"])
                field = rng.choice(fields[protocol_part])
                side = rng.choice(["request", "response", "both"])
                parts.append((field, side, text))
            ctx = _ctx(parts)
            got, expected = _actual([rule], ctx), _oracle_regex([rule], ctx)
            assert got == expected, {"batch": batch, "pattern": pattern, "cs": cs,
                                     "protocol": protocol, "direction": direction,
                                     "parts": parts, "got": got, "expected": expected}
            compared += len(parts)
            hits += bool(expected)
    assert compiled >= 180
    assert compared >= 3000
    assert hits >= 150, ("fuzz must exercise real hits, not only misses", hits)
