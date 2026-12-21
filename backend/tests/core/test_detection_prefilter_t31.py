"""t31: joined-regex safety must skip comments/classes and fail closed on flags.

Regression source: t30 QA cases.  A bracketed comment body such as (?#[)
used to leave the lexical check in character-class state, hiding a real
anchor and taking the newline-joined fast path.  These tests use a separate
per-part oracle and never skip.
"""
from __future__ import annotations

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
    """Independent legacy per-part search; deliberately not ids_engine."""
    hits = []
    for rule in rules:
        cs = bool((rule.match or {}).get("case_sensitive", False))
        for part in ctx.parts:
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


def _regex_rule(pattern, cs=False):
    # Builtin membership skips the custom-rule ReDoS gate; these fixtures are
    # exercising the joined/per-part equivalence decision, not admission.
    return SimpleNamespace(sid="t31", protocol="generic", pattern_type="regex",
                           pattern=pattern, match={"case_sensitive": cs},
                           enabled=True, is_builtin=True)


def _ctx(texts):
    return ids_engine.ScanContext(parts=[
        ids_engine.Part("generic.payload", "both", text) for text in texts
    ])


def _prepared(pattern, cs=False):
    rules = ids_engine.prepare_scan_rules([_regex_rule(pattern, cs=cs)])
    assert len(rules) == 1, pattern
    return rules


@pytest.mark.parametrize("pattern,texts,field", [
    # Exact QA reproducers: bracket in comment must not mask a real anchor.
    (r"(?#[)^foo", ["nomatch", "foo"], "foo"),
    (r"foo(?#[)$", ["foo", "nomatch"], "foo"),
    # Python comments also honor escaped parentheses; the following ^ is real.
    (r"(?#foo\)bar)^foo", ["nomatch", "foo"], "foo"),
    # The same shapes without a surviving anchor stay on the fast path.
    (r"(?#[)foo", ["nomatch", "foo"], "foo"),
    (r"(?#foo\)bar)foo", ["nomatch", "foo"], "foo"),
])
@pytest.mark.parametrize("cs", [False, True])
def test_t30_comment_bracket_regressions_match_per_part_oracle(pattern, texts, field, cs):
    rule = _regex_rule(pattern, cs=cs)
    ctx = _ctx(texts)
    prepared = _prepared(pattern, cs=cs)
    got = _actual([rule], ctx)
    expected = _oracle_regex([rule], ctx)
    assert got == expected
    assert got and got[0][1] == "generic.payload" and got[0][3] == field
    assert prepared[0].joined_regex is (pattern in (r"(?#[)foo", r"(?#foo\)bar)foo"))


@pytest.mark.parametrize("pattern", [
    r"(?#[)^foo",
    r"foo(?#[)$",
    r"(?#foo\)bar)^foo",
    r"(?=foo)foo",
    r"(?!foo)foo",
    r"(?<=x)foo",
    r"(?<!x)foo",
    r"\Afoo",
    r"foo\Z",
    r"foo\z",
    r"(?x) f o o $",
    r"(?ax) ^ f o o",
    r"(?x: f o o $)",
    r"(?i:^foo)",
    r"(?i:foo)",
    r"(?m)^foo$",
    r"(?m)foo",
    r"(?P<g>^foo)",
    r"(?P<g>a)(?P=g)",
    r"(?>^foo)",
    r"(a)?(?(1)b|c)",
    r"(a)\1",
    r"(?:^foo)",
    r"[]a]^foo",
    r"[^]]$",
    r"[a^$]$",
    r"[\^\]$]^foo",
    r"(?x)#[)^foo",
])
def test_boundary_sensitive_flags_groups_and_masked_anchors_fail_closed(pattern):
    re.compile(pattern)  # Every rejected fixture is valid Python regex syntax.
    assert ids_engine._joined_regex_safe(pattern) is False


@pytest.mark.parametrize("pattern", [
    r"(?#[)foo",
    r"foo(?#[)bar",
    r"(?#foo\)bar)foo",
    r"(?i)foo",
    r"(?ai)foo",
    r"(?s)foo.bar",
    r"(?si)a.b",
    r"(?u)foo",
    r"(?:foo)bar",
    r"(?:foo|bar)baz",
    r"(foo)bar",
    r"[]^]foo",
    r"[]a]foo",
    r"[^]]foo",
    r"[a^$]foo",
    r"[\^\]$]foo",
    r"[\x5d]foo",
])
def test_only_proven_transparent_constructs_keep_joined_path(pattern):
    re.compile(pattern)
    assert ids_engine._joined_regex_safe(pattern) is True


@pytest.mark.parametrize("pattern,texts,expected_safe", [
    (r"(?#[)foo", ["nomatch", "foo"], True),
    (r"(?#foo\)bar)foo", ["nomatch", "foo"], True),
    (r"(?:^foo)", ["nomatch", "foo"], False),
    (r"(?P<g>^foo)", ["nomatch", "foo"], False),
    (r"(a)\1", ["zzz", "aa"], False),
    (r"(?=foo)foo", ["foobar", "zzz"], False),
    (r"(?<!x)foo", ["foo", "zzz"], False),
    (r"(?x) f o o $", ["foo", "nomatch"], False),
    (r"(?ax) ^ f o o", ["nomatch", "foo"], False),
    (r"(?x: f o o $)", ["foo", "nomatch"], False),
    (r"(?i:^foo)", ["nomatch", "foo"], False),
    (r"(?m)^foo$", ["foo", "nomatch"], False),
    (r"(?i)foo", ["nomatch", "FOO"], True),
    (r"(?s)foo.bar", ["foo", "bar", "fooXbar"], True),
    (r"(?si)a.b", ["a", "b", "A\nB"], True),
    (r"(?a)foo", ["nomatch", "foo"], True),
    # Class edge cases: first ] is literal; escaped ] and ^/$ literals too.
    (r"[]^]foo", ["nomatch", "^foo"], True),
    (r"[]a]foo", ["nomatch", "afoo"], True),
    (r"[^]]foo", ["foo", "afoo"], True),
    (r"[a^$]foo", ["nomatch", "afoo", "$foo"], True),
    (r"[\^\]$]foo", ["nomatch", "$foo"], True),
])
@pytest.mark.parametrize("cs", [False, True])
def test_tricky_comments_classes_and_flags_runtime_equivalence(pattern, texts, expected_safe, cs):
    rule = _regex_rule(pattern, cs=cs)
    ctx = _ctx(texts)
    prepared = _prepared(pattern, cs=cs)
    got = _actual([rule], ctx)
    expected = _oracle_regex([rule], ctx)
    assert prepared[0].joined_regex is expected_safe, pattern
    assert got == expected, (pattern, cs, got, expected)
    assert got, (pattern, cs)  # no vacuous equivalence: every case has a hit


@pytest.mark.parametrize("cs", [False, True])
def test_dotall_crossing_first_joined_hit_falls_back_to_later_in_part_hit(cs):
    # The first joined hit spans the synthetic newline and must be discarded;
    # the legacy loop then finds the real in-part match (also containing \n).
    pattern = r"(?s)a.b"
    rule = _regex_rule(pattern, cs=cs)
    ctx = _ctx(["a", "b", "zzz", "aXb"])
    prepared = _prepared(pattern, cs=cs)
    assert prepared[0].joined_regex is True
    got = _actual([rule], ctx)
    expected = _oracle_regex([rule], ctx)
    assert got == expected
    assert got and got[0][3] == "aXb"
