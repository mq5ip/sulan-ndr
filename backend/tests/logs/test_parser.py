"""Unit tests for the multi-format log parser (pure functions, no DB/network)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from app.domains.logs import parser

RFC5424 = (
    "<34>1 2026-01-15T08:30:00Z fw-edge-01 sshd 1234 ID47 - "
    'src=203.0.113.45 dst=10.0.10.5 spt=51234 dpt=22 user=root action=login_failed '
    'msg="Failed password for root"'
)
RFC3164 = (
    "<134>Jan 15 08:31:00 core-sw-01 kernel: [UFW BLOCK] IN=eth0 OUT= "
    "SRC=198.51.100.23 DST=10.0.30.10 SPT=44444 DPT=3389 PROTO=TCP"
)
CEF = (
    "CEF:0|Acme Security|IDS|2.1|1001|SQL Injection Attempt|8|"
    "rt=1768465800000 src=203.0.113.90 dst=10.0.20.8 spt=52000 dpt=443 "
    "suser=bob act=blocked cs1Label=Rule cs1=SQLI-1"
)
CEF_IN_SYSLOG = (
    "<134>Jan 15 08:30:00 fw1 CEF:0|Vendor|Firewall|1.0|200|Blocked inbound|7|"
    "src=10.1.1.5 dst=10.2.2.6 spt=1111 dpt=80 act=blocked"
)
LEEF = (
    "LEEF:2.0|Palo Alto Networks|PAN-OS|10.1|TRAFFIC|"
    "^src=198.51.100.66^dst=10.0.40.12^spt=40001^dpt=443^sev=High"
    "^usr=alice^action=blocked^msg=Threat prevented"
)
JSON_LOG = json.dumps(
    {
        "@timestamp": "2026-01-15T09:00:00Z",
        "host": {"name": "dc-01"},
        "source": {"ip": "203.0.113.90", "port": 52000},
        "destination": {"ip": "10.0.20.8", "port": 22},
        "user": {"name": "bob"},
        "event": {"action": "login_failed", "category": "authentication", "severity": "high"},
        "message": "Failed password",
    }
)
KV = (
    "ts=2026-01-15T09:10:00Z host=waf-01 src=10.0.50.21 dst=203.0.113.5 dport=443 "
    'user=charlie action=deny severity=warning msg="request blocked" vendor=Acme '
    "product=WAF log_type=firewall"
)
MALFORMED = "!!! this is not a log at all"
UTC = timezone.utc


def test_rfc5424_sample_parsed():
    res = parser.parse_log(RFC5424)
    assert res.parse_status == "parsed"
    assert res.parse_error is None
    assert res.format == "rfc5424"
    assert res.event_time == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert res.host == "fw-edge-01"
    assert res.device == "sshd"
    assert res.facility == "auth"
    assert res.severity == "critical"
    assert res.level_raw == "2"
    assert res.src_ip == "203.0.113.45"
    assert res.dst_ip == "10.0.10.5"
    assert res.src_port == 51234
    assert res.dst_port == 22
    assert res.user_name == "root"
    assert res.action == "login_failed"
    assert res.log_type == "auth"
    assert res.message == "Failed password for root"
    assert res.fields.get("syslog_version") == 1
    assert res.fields.get("app_name") == "sshd"


def test_rfc3164_sample_parsed():
    res = parser.parse_log(RFC3164)
    assert res.parse_status == "parsed"
    assert res.format == "rfc3164"
    assert res.host == "core-sw-01"
    assert res.device == "kernel"
    assert res.facility == "local0"
    assert res.severity == "info"
    assert res.level_raw == "6"
    assert res.src_ip == "198.51.100.23"
    assert res.dst_ip == "10.0.30.10"
    assert res.src_port == 44444
    assert res.dst_port == 3389
    assert res.log_type == "firewall"
    assert "UFW BLOCK" in res.message
    assert res.event_time == datetime(2026, 1, 15, 8, 31, tzinfo=UTC)


def test_cef_sample_parsed():
    res = parser.parse_log(CEF)
    assert res.parse_status == "parsed"
    assert res.format == "cef"
    assert res.vendor == "Acme Security"
    assert res.product == "IDS"
    assert res.severity == "high"
    assert res.level_raw == "8"
    assert res.src_ip == "203.0.113.90"
    assert res.dst_ip == "10.0.20.8"
    assert res.src_port == 52000
    assert res.dst_port == 443
    assert res.user_name == "bob"
    assert res.action == "blocked"
    assert res.log_type == "ids"
    assert res.message == "SQL Injection Attempt"
    assert res.event_time == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert res.fields.get("cs1") == "SQLI-1"


def test_cef_embedded_in_syslog():
    res = parser.parse_log(CEF_IN_SYSLOG)
    assert res.parse_status == "parsed"
    assert res.format == "cef"
    assert res.host == "fw1"
    assert res.facility == "local0"
    assert res.vendor == "Vendor"
    assert res.product == "Firewall"
    assert res.severity == "high"
    assert res.level_raw == "7"
    assert res.src_ip == "10.1.1.5"
    assert res.dst_ip == "10.2.2.6"
    assert res.action == "blocked"
    assert res.event_time == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert res.message == "Blocked inbound"


def test_leef_sample_parsed():
    recv = datetime(2026, 2, 1, 12, 0, tzinfo=UTC)
    res = parser.parse_log(LEEF, received_at=recv)
    assert res.parse_status == "parsed"
    assert res.format == "leef"
    assert res.vendor == "Palo Alto Networks"
    assert res.product == "PAN-OS"
    assert res.severity == "high"
    assert res.level_raw == "High"
    assert res.src_ip == "198.51.100.66"
    assert res.dst_ip == "10.0.40.12"
    assert res.src_port == 40001
    assert res.dst_port == 443
    assert res.user_name == "alice"
    assert res.action == "blocked"
    assert res.log_type == "firewall"
    assert res.message == "Threat prevented"
    assert res.event_time == recv


def test_json_ecs_sample_parsed():
    res = parser.parse_log(JSON_LOG)
    assert res.parse_status == "parsed"
    assert res.format == "json"
    assert res.host == "dc-01"
    assert res.severity == "high"
    assert res.level_raw == "high"
    assert res.src_ip == "203.0.113.90"
    assert res.dst_ip == "10.0.20.8"
    assert res.src_port == 52000
    assert res.dst_port == 22
    assert res.user_name == "bob"
    assert res.action == "login_failed"
    assert res.log_type == "authentication"
    assert res.message == "Failed password"
    assert res.event_time == datetime(2026, 1, 15, 9, 0, tzinfo=UTC)
    assert res.fields.get("source.ip") == "203.0.113.90"


def test_kv_sample_parsed():
    res = parser.parse_log(KV)
    assert res.parse_status == "parsed"
    assert res.format == "kv"
    assert res.host == "waf-01"
    assert res.vendor == "Acme"
    assert res.product == "WAF"
    assert res.severity == "medium"
    assert res.level_raw == "warning"
    assert res.src_ip == "10.0.50.21"
    assert res.dst_ip == "203.0.113.5"
    assert res.dst_port == 443
    assert res.user_name == "charlie"
    assert res.action == "deny"
    assert res.log_type == "firewall"
    assert res.message == "request blocked"
    assert res.event_time == datetime(2026, 1, 15, 9, 10, tzinfo=UTC)


def test_malformed_marked_failed():
    received = datetime(2026, 3, 1, tzinfo=UTC)
    res = parser.parse_log(MALFORMED, received_at=received)
    assert res.parse_status == "failed"
    assert res.severity == "unknown"
    assert res.format is None
    assert res.parse_error
    assert res.message == MALFORMED
    assert res.event_time == received
    kwargs = res.as_kwargs(MALFORMED)
    assert kwargs["raw"] == MALFORMED
    assert kwargs["parse_status"] == "failed"
    assert kwargs["severity"] == "unknown"


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "x" * 10000, "\x00\x01\x02", "{{{{", "CEF:0|only|two", "<999>bad", "= = =", "[]", "{"],
)
def test_parser_never_raises(raw):
    res = parser.parse_log(raw)
    assert res.parse_status in ("parsed", "failed")
    assert res.severity in parser.VALID_SEVERITIES


@pytest.mark.parametrize(
    "raw,expected",
    [("0", "critical"), ("1", "critical"), ("2", "critical"), ("3", "high"), ("4", "medium"),
     ("5", "info"), ("6", "info"), ("7", "info")],
)
def test_syslog_severity_mapping(raw, expected):
    assert parser.normalize_severity(raw, "syslog") == expected


@pytest.mark.parametrize(
    "raw,expected",
    [("0", "low"), ("2", "low"), ("4", "medium"), ("6", "medium"), ("8", "high"), ("10", "critical"),
     ("low", "low"), ("medium", "medium"), ("high", "high"), ("critical", "critical"),
     ("warning", "medium"), ("informational", "info"), ("High", "high"), ("unk", "unknown")],
)
def test_generic_severity_mapping(raw, expected):
    assert parser.normalize_severity(raw, "generic") == expected


def test_coerce_time_variants():
    assert parser.coerce_time("2026-01-15T08:30:00+08:00") == datetime(2026, 1, 15, 0, 30, tzinfo=UTC)
    assert parser.coerce_time("2026-01-15T08:30:00Z") == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert parser.coerce_time(1768465800) == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert parser.coerce_time("2026-01-15 08:30:00") == datetime(2026, 1, 15, 8, 30, tzinfo=UTC)
    assert parser.coerce_time("not-a-time") is None
    assert parser.coerce_time(None) is None


def test_event_time_defaults_to_received():
    recv = datetime(2026, 4, 1, 10, 0, tzinfo=UTC)
    res = parser.parse_log("host=h1 action=deny msg=hello", received_at=recv)
    assert res.parse_status == "parsed"
    assert res.host == "h1"
    assert res.event_time == recv
    res2 = parser.parse_log(KV.split("ts=", 1)[1].split(" ", 1)[1], received_at=recv)
    assert res2.parse_status == "parsed"
    assert res2.event_time == recv


def test_detect_format_all():
    assert parser.detect_format(RFC5424) == "rfc5424"
    assert parser.detect_format(RFC3164) == "rfc3164"
    assert parser.detect_format(CEF) == "cef"
    assert parser.detect_format(CEF_IN_SYSLOG) == "cef"
    assert parser.detect_format(LEEF) == "leef"
    assert parser.detect_format(JSON_LOG) == "json"
    assert parser.detect_format(KV) == "kv"
    with pytest.raises(ValueError):
        parser.detect_format(MALFORMED)


def test_explicit_format_override():
    res = parser.parse_log(CEF, fmt="cef")
    assert res.parse_status == "parsed" and res.format == "cef"
    wrong = parser.parse_log(CEF, fmt="rfc5424")
    assert wrong.parse_status == "failed"


def test_as_kwargs_column_keys():
    res = parser.parse_log(RFC5424)
    kwargs = res.as_kwargs(RFC5424)
    assert set(kwargs) == {
        "parse_status", "parse_error", "format", "event_time", "host", "device", "vendor",
        "product", "facility", "severity", "level_raw", "src_ip", "dst_ip", "src_port",
        "dst_port", "user_name", "action", "log_type", "message", "raw", "fields",
    }
    assert kwargs["raw"] == RFC5424


def test_log_content_is_never_evaluated():
    payload = "$(rm -rf /); {{7*7}}; __import__('os').system('id')"
    text = json.dumps({"host": "h1", "message": payload})
    res = parser.parse_log(text)
    assert res.parse_status == "parsed"
    assert res.message == payload
    assert res.host == "h1"


def test_rfc5424_structured_data_with_spaces_and_multiple_elements():
    text = (
        "<34>1 2026-01-15T08:30:00Z fw-edge-01 sshd 1234 ID47 "
        '[exampleSDID@32473 src="203.0.113.45" dst="10.0.10.5" spt="51234" dpt="22" suser="root"]'
        '[meta@99 note="a b c"] Failed password for root'
    )
    res = parser.parse_log(text)
    assert res.parse_status == "parsed", res.parse_error
    assert res.format == "rfc5424"
    assert res.src_ip == "203.0.113.45"
    assert res.dst_ip == "10.0.10.5"
    assert res.src_port == 51234
    assert res.dst_port == 22
    assert res.user_name == "root"
    assert res.message == "Failed password for root"
    assert res.fields["exampleSDID@32473"]["src"] == "203.0.113.45"
    assert res.fields["meta@99"]["note"] == "a b c"


def test_rfc5424_nil_structured_data_and_message_only():
    text = "<34>1 2026-01-15T08:30:00Z h1 app 1 ID1 - hello world"
    res = parser.parse_log(text)
    assert res.parse_status == "parsed", res.parse_error
    assert res.message == "hello world"
    assert res.host == "h1"
    assert res.device == "app"
    # no message part at all
    bare_text = "<34>1 2026-01-15T08:30:00Z h1 app 1 ID1 -"
    bare = parser.parse_log(bare_text)
    assert bare.parse_status == "parsed", bare.parse_error
    assert bare.host == "h1"
    assert bare.severity == "critical"
    assert bare.message in ("", None, bare_text)


def test_rfc5424_unterminated_structured_data_fails_cleanly():
    text = '<34>1 2026-01-15T08:30:00Z h1 app 1 ID1 [sd@1 k="v" broken'
    res = parser.parse_log(text)
    assert res.parse_status == "failed"
    assert res.parse_error
    assert res.severity == "unknown"
