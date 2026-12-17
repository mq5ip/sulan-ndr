import ipaddress

import pytest

import app.core.outbound as outbound
from app.core.errors import ValidationAppError
from app.core.outbound import (
    blocked_ip_reason,
    check_outbound_url,
    safe_csv_cell,
    validate_outbound_url,
)

BLOCKED_URLS = [
    "http://127.0.0.1/",
    "http://127.1/",
    "http://2130706433/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://169.254.169.254/latest/meta-data/",
    "http://100.100.100.200/",
    "http://0.0.0.0/",
    "http://10.0.0.5/",
    "http://172.16.0.5/",
    "http://192.168.1.10/",
    "http://100.64.0.1/",
    "http://localhost/",
    "http://foo.localhost/",
    "http://metadata.google.internal/",
    "http://service.local/",
    "http://service.internal/",
    "http://[fd00:ec2::254]/",
]


@pytest.mark.parametrize("url", BLOCKED_URLS)
def test_validate_outbound_url_blocks_ssrf_targets(url):
    with pytest.raises(ValidationAppError) as excinfo:
        validate_outbound_url(url)
    err = excinfo.value
    assert err.status_code == 422
    assert isinstance(err.details, dict)
    assert err.details["reason"] == "ssrf_blocked"
    assert err.details["field"] == "base_url"


def test_validate_outbound_url_rejects_invalid_shapes():
    for bad in (
        "ftp://example.com/x",
        "https://user:pass@example.com/x",
        "not a url",
        "http:///nohost",
        "http://example.com:99999/",
        "",
    ):
        with pytest.raises(ValidationAppError) as excinfo:
            validate_outbound_url(bad)
        assert excinfo.value.details["reason"] == "invalid_url", bad


def test_validate_outbound_url_accepts_public_ip_and_https_only_mode():
    assert validate_outbound_url("https://93.184.216.34/hook") == "https://93.184.216.34/hook"
    with pytest.raises(ValidationAppError) as excinfo:
        validate_outbound_url("http://93.184.216.34/hook", require_https=True)
    assert excinfo.value.details["reason"] == "invalid_url"


def test_unresolvable_name_is_tolerated_at_config_but_rejected_at_send_time(monkeypatch):
    monkeypatch.setattr(outbound, "_resolve_host", lambda host, port: [])
    assert validate_outbound_url("https://upgrade.example.com/pkg.tar.gz") == "https://upgrade.example.com/pkg.tar.gz"
    with pytest.raises(ValidationAppError) as excinfo:
        check_outbound_url("https://upgrade.example.com/pkg.tar.gz")
    assert excinfo.value.details["reason"] == "ssrf_blocked"


def test_every_dns_answer_is_validated(monkeypatch):
    monkeypatch.setattr(outbound, "_resolve_host", lambda host, port: [ipaddress.ip_address("127.0.0.1")])
    with pytest.raises(ValidationAppError) as excinfo:
        validate_outbound_url("https://rebind.example.com/")
    assert excinfo.value.details["reason"] == "ssrf_blocked"
    monkeypatch.setattr(
        outbound, "_resolve_host",
        lambda host, port: [ipaddress.ip_address("93.184.216.34"), ipaddress.ip_address("10.0.0.7")],
    )
    with pytest.raises(ValidationAppError) as excinfo:
        check_outbound_url("https://mixed.example.com/")
    assert excinfo.value.details["reason"] == "ssrf_blocked"


def test_allow_local_unlocks_only_loopback():
    assert blocked_ip_reason(ipaddress.ip_address("127.0.0.1"), allow_local=True) is None
    assert blocked_ip_reason(ipaddress.ip_address("10.0.0.1"), allow_local=True) == "private"
    assert blocked_ip_reason(ipaddress.ip_address("10.0.0.1"), allow_private=True) is None
    # metadata / link-local are never unlocked
    assert blocked_ip_reason(ipaddress.ip_address("169.254.169.254"), allow_local=True, allow_private=True) == "metadata"
    assert blocked_ip_reason(ipaddress.ip_address("169.254.1.1"), allow_local=True, allow_private=True) == "link_local"
    assert blocked_ip_reason(ipaddress.ip_address("100.100.100.200"), allow_private=True) == "metadata"
    assert blocked_ip_reason(ipaddress.ip_address("100.64.0.1")) == "private"
    assert validate_outbound_url("http://127.0.0.1:11434/v1", allow_local=True) == "http://127.0.0.1:11434/v1"
    with pytest.raises(ValidationAppError):
        validate_outbound_url("http://10.0.0.9/v1", allow_local=True)


def test_notification_webhook_uses_shared_ssrf_guard(client, admin_headers, monkeypatch):
    # Pin the nip.io test host to loopback instead of relying on external DNS.
    real_resolve = outbound._resolve_host
    def fake_resolve(host, port):
        if host == "127.0.0.1.nip.io":
            return [ipaddress.ip_address("127.0.0.1")]
        return real_resolve(host, port)
    monkeypatch.setattr(outbound, "_resolve_host", fake_resolve)
    for i, bad in enumerate(("http://127.1/hook", "http://2130706433/hook", "http://127.0.0.1.nip.io/hook", "http://10.0.0.5:8080/hook")):
        r = client.post(
            "/api/v1/notifications/channels",
            headers=admin_headers,
            json={"name": f"ssrf-{i}", "type": "webhook", "config": {"url": bad}},
        )
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["error"]["details"]["reason"] == "ssrf_blocked", bad


def test_safe_csv_cell_neutralises_formula_prefixes():
    assert safe_csv_cell("=1+1") == "'=1+1"
    assert safe_csv_cell("+cmd") == "'+cmd"
    assert safe_csv_cell("-2+3") == "'-2+3"
    assert safe_csv_cell("@SUM(A1)") == "'@SUM(A1)"
    assert safe_csv_cell("\t=1") == "'\t=1"
    assert safe_csv_cell("\r=1") == "'\r=1"
    assert safe_csv_cell("plain") == "plain"
    assert safe_csv_cell("10.0.0.1") == "10.0.0.1"
    assert safe_csv_cell(None) is None
    assert safe_csv_cell(123) == 123
