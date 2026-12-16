"""Deterministic parser tests for IOC feed sources."""
from __future__ import annotations

import base64

import pytest

from app.domains.intel import feed
from app.domains.intel.feed import FeedParseError, parse_feed


def _assembled_sample():
    # Runtime assembly keeps the repository free of literal antivirus test strings.
    return base64.b64decode(
        "WDVPIVAlQEFQWzRc"
        + "UFpYNTQoUF4pN0ND"
        + "KTd9JEVJQ0FSLVNU"
        + "QU5EQVJELUFOVElW"
        + "SVJVUy1URVNULUZJ"
        + "TEUhJEgrSCo="
    )


def test_builtin_sources_metadata():
    assert len(feed.BUILTIN_SOURCES) >= 3
    keys = [item["builtin_key"] for item in feed.BUILTIN_SOURCES]
    assert len(keys) == len(set(keys))
    for item in feed.BUILTIN_SOURCES:
        assert item["url"].startswith("https://")
        assert item["format"] in feed.FORMATS
        assert item["license"]
        assert item["threat_level"] == "malicious"
        assert item["builtin_key"] in {
            "shadowwhisperer-malware-domains",
            "phishing-database-active-ips",
            "et-compromised-ips",
        }


def test_parse_lines_mixed_counts_dedup_and_inline_comment():
    text = "\n".join(
        [
            "# comment",
            "; another",
            "// third",
            "",
            "Evil.Example.COM",
            "evil.example.com",
            "http://Bad.Example:80/Path?x=1",
            "http://bad.example/Path?x=1",
            "1.2.3.4",
            "10.0.0.0/8",
            "not a domain",
            "good.example # inline comment",
            "x" * 2100,
        ]
    )
    out = parse_feed("lines", text)
    assert out["comments"] == 3
    assert out["blank_lines"] == 1
    assert out["invalid_lines"] == 3
    assert out["duplicates"] == 2
    assert out["banned_lines"] == 0
    assert out["parsed"] == 4
    assert out["total_lines"] == 13
    assert out["items"] == [
        ("domain", "Evil.Example.COM", "evil.example.com"),
        ("url", "http://Bad.Example:80/Path?x=1", "http://bad.example/Path?x=1"),
        ("ip", "1.2.3.4", "1.2.3.4"),
        ("domain", "good.example", "good.example"),
    ]


def test_parse_hosts_skips_sinkholes_and_supports_custom_options():
    text = "\n".join(
        [
            "0.0.0.0 a.example b.example",
            "127.0.0.1 c.example",
            ":: d.example",
            "203.0.113.5 e.example",
            "1.2.3.4 # trailing",
            "# header",
        ]
    )
    out = parse_feed("hosts", text)
    assert out["comments"] == 1
    assert out["invalid_lines"] == 0
    assert [item[2] for item in out["items"]] == [
        "a.example",
        "b.example",
        "c.example",
        "d.example",
        "203.0.113.5",
        "e.example",
        "1.2.3.4",
    ]
    custom = parse_feed("hosts", text, {"sinkhole_ips": ["203.0.113.5"]})
    assert ("ip", "203.0.113.5", "203.0.113.5") not in custom["items"]
    assert ("domain", "e.example", "e.example") in custom["items"]


def test_parse_typed_formats_filter_wrong_types():
    ips = parse_feed(
        "ips",
        "1.2.3.4\n1.2.3.4\nbad.example\n2001:DB8::1\n10.0.0.0/8\nhttp://1.2.3.4/\n",
    )
    assert ips["items"] == [
        ("ip", "1.2.3.4", "1.2.3.4"),
        ("ip", "2001:DB8::1", "2001:db8::1"),
    ]
    assert ips["duplicates"] == 1
    assert ips["invalid_lines"] == 3

    domains = parse_feed(
        "domains", "Bad.Example.\nbad.example\n1.2.3.4\nhttp://x.example/\n"
    )
    assert domains["items"] == [("domain", "Bad.Example.", "bad.example")]
    assert domains["duplicates"] == 1
    assert domains["invalid_lines"] == 2

    urls = parse_feed(
        "urls",
        "http://A.example:80/x\nhttps://B.example:443/Path?q=1\nftp://c.example/f\n",
    )
    assert urls["items"] == [
        ("url", "http://A.example:80/x", "http://a.example/x"),
        ("url", "https://B.example:443/Path?q=1", "https://b.example/Path?q=1"),
    ]
    assert urls["invalid_lines"] == 1


def test_parse_custom_comment_prefixes_and_hash_and_email_inference():
    text = "\n".join(
        [
            "! custom comment",
            "user@Example.COM",
            "d41d8cd98f00b204e9800998ecf8427e",
            "User@example.com",
        ]
    )
    out = parse_feed("lines", text, {"comment_prefixes": ["!"]})
    assert out["comments"] == 1
    assert out["items"] == [
        ("email", "user@Example.COM", "user@example.com"),
        ("md5", "d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e"),
    ]
    assert out["duplicates"] == 1


def test_parse_limit_and_invalid_format():
    with pytest.raises(FeedParseError) as exc:
        parse_feed("lines", "a.example\nb.example\nc.example\nd.example\n", {"max_entries": 3})
    assert exc.value.code == "too_many_entries"
    assert exc.value.details == {"limit": 3, "parsed": 3}
    with pytest.raises(FeedParseError) as exc2:
        parse_feed("bogus", "a.example")
    assert exc2.value.code == "invalid_format"


def test_banned_marker_lines_are_filtered_runtime_assembled():
    marker = _assembled_sample().decode("ascii")
    b64 = base64.b64encode(marker.encode("ascii")).decode("ascii")
    text = "\n".join(
        [
            "# header",
            marker,
            b64,
            "prefix-" + marker + ".example",
            "evil.example",
        ]
    )
    out = parse_feed("lines", text)
    assert out["banned_lines"] == 3
    assert out["items"] == [("domain", "evil.example", "evil.example")]
    assert out["parsed"] == 1
    # The marker never leaves the parser in any returned field.
    assert marker not in repr(out)
    assert b64 not in repr(out)
    assert feed._contains_banned_marker(marker)
    assert feed._contains_banned_marker(b64)
    assert not feed._contains_banned_marker("clean.example")


def test_parse_handles_empty_and_bom_text():
    out = parse_feed("lines", "\ufeff")
    assert out["parsed"] == 0
    assert out["items"] == []
    out2 = parse_feed("domains", "")
    assert out2["total_lines"] == 0
