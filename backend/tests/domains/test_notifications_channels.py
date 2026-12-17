"""t11: 通知渠道（channels）测试：CRUD/脱敏/SSRF 校验/平台载荷与签名/发送。"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from sqlalchemy import select

import app.core.outbound as outbound
import app.domains.notifications.channels as nch
import app.domains.notifications.service as nsvc
from app.models.auth import AuditLog

N = "/api/v1/notifications"

WECOM_URL = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=693a91f6-7xxx"
FEISHU_URL = "https://open.feishu.cn/open-apis/bot/v2/hook/abc"
DING_URL = "https://oapi.dingtalk.com/robot/send?access_token=abc"


class FakeHttp:
    def __init__(self):
        self.calls = []
        self.status_code = 200
        self.body = '{"errcode": 0, "errmsg": "ok"}'
        self.raise_exc = None

    def __call__(self, method, url, *, headers=None, json_body=None, data=None, timeout=5.0, verify=True):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}),
                           "json": json_body, "data": data, "timeout": timeout, "verify": verify})
        if self.raise_exc is not None:
            raise self.raise_exc
        return nch.HttpResult(self.status_code, self.body)


@pytest.fixture()
def fake_http(monkeypatch):
    fh = FakeHttp()
    monkeypatch.setattr(nch, "http_request", fh)
    return fh


@pytest.fixture()
def local_server():
    state = {"code": 200, "body": b'{"errcode": 0, "errmsg": "ok"}'}
    records = []

    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
            records.append({"method": self.command, "path": self.path,
                            "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
            resp = state["body"]
            self.send_response(state["code"])
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        do_POST = _handle
        do_PUT = _handle
        do_GET = _handle

        def log_message(self, *args):
            pass

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield {"url": f"http://127.0.0.1:{srv.server_address[1]}", "records": records, "state": state}
    finally:
        srv.shutdown()
        srv.server_close()


def _create(client, headers, **kw):
    body = {"name": kw.pop("name", "ch-1"), "type": kw.pop("type", "wecom"),
            "config": kw.pop("config", {"webhook_url": WECOM_URL, "secret": "s3cr3t"})}
    body.update(kw)
    return client.post(N + "/channels", json=body, headers=headers)


def _audit_actions(db, resource_id):
    db.expire_all()
    rows = db.scalars(select(AuditLog).where(AuditLog.resource_id == str(resource_id)).order_by(AuditLog.id.asc())).all()
    return [r.action for r in rows]


# ---------------------------------------------------------------------------
# CRUD + masking + permissions
# ---------------------------------------------------------------------------
def test_channel_crud_masking_and_audit(client, admin_headers, analyst_headers, viewer_headers, db_session):
    r = _create(client, admin_headers, name="企业微信运维", events=None)
    assert r.status_code == 201, r.text
    ch = r.json()
    cid = ch["id"]
    assert ch["name"] == "企业微信运维" and ch["type"] == "wecom" and ch["enabled"] is True
    # secrets are never echoed
    assert ch["config"]["secret"] == "***"
    assert ch["config"]["webhook_url"] == WECOM_URL
    assert ch["has_config_secret"] is True
    # API defaults (not model defaults)
    assert ch["events"] == ["alert.created", "incident.created"]
    assert ch["min_severity"] == "high"
    assert ch["timeout_seconds"] == 5.0
    assert ch["last_test_status"] is None and ch["last_test_at"] is None
    assert ch["created_at"].endswith("Z")

    # viewer can read; list is paginated and masked
    r = client.get(N + "/channels", headers=viewer_headers)
    assert r.status_code == 200
    page = r.json()
    assert set(page) == {"items", "total", "page", "page_size", "pages"}
    assert page["total"] == 1 and page["items"][0]["config"]["secret"] == "***"
    r = client.get(N + "/channels/" + str(cid), headers=viewer_headers)
    assert r.status_code == 200 and r.json()["id"] == cid

    # analyst/viewer cannot write
    for hdrs in (analyst_headers, viewer_headers):
        r = client.post(N + "/channels", json={"name": "x", "type": "wecom", "config": {"webhook_url": WECOM_URL}}, headers=hdrs)
        assert r.status_code == 403
        r = client.patch(N + "/channels/" + str(cid), json={"enabled": False}, headers=hdrs)
        assert r.status_code == 403
        r = client.delete(N + "/channels/" + str(cid), headers=hdrs)
        assert r.status_code == 403

    # duplicate name -> 409
    r = _create(client, admin_headers, name="企业微信运维")
    assert r.status_code == 409

    # PATCH: masked / omitted sensitive value stays unchanged; "" clears; other keys merge
    r = client.patch(N + "/channels/" + str(cid), headers=admin_headers,
                     json={"config": {"secret": "***", "mention_mobiles": ["13800138000"]}})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["has_config_secret"] is True and body["config"]["secret"] == "***"
    assert body["config"]["webhook_url"] == WECOM_URL
    assert body["config"]["mention_mobiles"] == ["13800138000"]

    r = client.patch(N + "/channels/" + str(cid), headers=admin_headers,
                     json={"config": {"secret": ""}, "min_severity": "critical", "timeout_seconds": 12})
    assert r.status_code == 200
    body = r.json()
    assert body["has_config_secret"] is False and "secret" not in body["config"]
    assert body["min_severity"] == "critical" and body["timeout_seconds"] == 12.0
    assert body["config"]["webhook_url"] == WECOM_URL

    # changing channel type is rejected
    r = client.patch(N + "/channels/" + str(cid), headers=admin_headers, json={"type": "feishu"})
    assert r.status_code == 422

    # validation errors on update do not corrupt existing config
    r = client.patch(N + "/channels/" + str(cid), headers=admin_headers, json={"config": {"webhook_url": "ftp://x"}})
    assert r.status_code == 422
    r = client.get(N + "/channels/" + str(cid), headers=admin_headers)
    assert r.json()["config"]["webhook_url"] == WECOM_URL

    # audit trail
    actions = _audit_actions(db_session, cid)
    assert "notification.channel.create" in actions and "notification.channel.update" in actions

    # delete cascades routes + deliveries, 204
    r = client.post(N + "/routes", headers=admin_headers,
                    json={"name": "route-1", "channel_id": cid, "match": {"events": ["alert.created"]}})
    assert r.status_code == 201
    r = client.delete(N + "/channels/" + str(cid), headers=admin_headers)
    assert r.status_code == 204 and r.content == b""
    assert client.get(N + "/channels/" + str(cid), headers=admin_headers).status_code == 404
    assert client.get(N + "/routes", headers=admin_headers).json()["total"] == 0
    assert "notification.channel.delete" in _audit_actions(db_session, cid)


def test_channel_validation_errors(client, admin_headers):
    cases = [
        ("bad-type", {"webhook_url": WECOM_URL}),
        ("no-config-", None),
    ]
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "sms", "config": {"a": 1}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom"})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "", "type": "wecom", "config": {"webhook_url": WECOM_URL}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom", "config": {}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom", "config": {"webhook_url": WECOM_URL, "msg_type": "card"}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom", "config": {"webhook_url": WECOM_URL}, "events": ["alert.created"], "min_severity": "bogus"})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom", "config": {"webhook_url": WECOM_URL}, "timeout_seconds": 0})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "x", "type": "wecom", "config": {"webhook_url": WECOM_URL}, "timeout_seconds": 31})
    assert r.status_code == 422
    # feishu / dingtalk validation
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "f", "type": "feishu", "config": {"webhook_url": FEISHU_URL, "mention_all": "yes"}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "d", "type": "dingtalk", "config": {"webhook_url": DING_URL, "at_all": 1}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "d", "type": "dingtalk", "config": {"webhook_url": DING_URL, "at_mobiles": "138"}})
    assert r.status_code == 422
    # generic webhook validation
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "w", "type": "webhook", "config": {"url": "http://10.0.0.5/hook", "method": "GET"}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "w", "type": "webhook", "config": {"url": "http://10.0.0.5/hook", "headers": {"X": 1}}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "w", "type": "webhook", "config": {"url": "http://10.0.0.5/hook", "body_template": 5}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "w", "type": "webhook", "config": {"url": "http://10.0.0.5/hook", "timeout_seconds": 99}})
    assert r.status_code == 422
    # email validation
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "e", "type": "email", "config": {"smtp_host": "10.0.0.5"}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "e", "type": "email", "config": {"smtp_host": "10.0.0.5", "from_addr": "bad"}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "e", "type": "email", "config": {"smtp_host": "10.0.0.5", "from_addr": "a@b.com", "to_addrs": []}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "e", "type": "email", "config": {"smtp_host": "10.0.0.5", "from_addr": "a@b.com", "to_addrs": ["c@d.com"], "use_tls": True, "use_ssl": True}})
    assert r.status_code == 422
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "e", "type": "email", "config": {"smtp_host": "10.0.0.5", "from_addr": "a@b.com", "to_addrs": ["c@d.com"], "smtp_port": 70000}})
    assert r.status_code == 422
    # nothing was created
    assert client.get(N + "/channels", headers=admin_headers).json()["total"] == 0


def test_channel_ssrf_protection(client, admin_headers, monkeypatch):
    # Deterministic DNS: public nip.io may resolve anywhere depending on upstream
    # resolver; pin the rebinding-style hostname to loopback so the guard is tested.
    real_resolve = outbound._resolve_host
    def fake_resolve(host, port):
        if host == "127.0.0.1.nip.io":
            return [ipaddress.ip_address("127.0.0.1")]
        return real_resolve(host, port)
    monkeypatch.setattr(outbound, "_resolve_host", fake_resolve)
    blocked = [
        "http://127.0.0.1/hook", "http://127.5.5.5:8080/hook", "http://localhost/hook",
        "http://foo.localhost/hook", "http://[::1]/hook", "http://[::ffff:127.0.0.1]/hook",
        "http://169.254.169.254/latest/meta-data", "http://169.254.1.2/hook", "http://0.0.0.0/hook",
        "http://metadata.google.internal/computeMetadata/v1",
    ]
    for i, url in enumerate(blocked):
        r = client.post(N + "/channels", headers=admin_headers,
                        json={"name": f"ssrf-{i}", "type": "wecom", "config": {"webhook_url": url}})
        assert r.status_code == 422, (url, r.status_code, r.text)
        err = r.json()["error"]
        assert err["code"] == "VALIDATION_ERROR"
        assert err["details"]["reason"] == "ssrf_blocked", (url, err)
        assert err["details"]["field"] == "config.webhook_url"
    for url in ("ftp://example.com/hook", "file:///etc/passwd", "nota-url", ""):
        r = client.post(N + "/channels", headers=admin_headers,
                        json={"name": "bad-" + url[:6], "type": "webhook", "config": {"url": url}})
        assert r.status_code == 422, url
    # T30 F-02 / T31 S-08: private network targets are rejected too (not only loopback);
    # https public hosts still work.
    for bad in ("http://10.0.0.5:8080/hook", "http://192.168.1.20/hook", "http://172.16.0.9/hook",
                "http://100.64.0.1/hook", "http://0x7f000001/hook", "http://2130706433/hook",
                "http://127.1/hook", "http://127.0.0.1.nip.io/hook", "http://[::ffff:10.0.0.5]/hook"):
        r = client.post(N + "/channels", headers=admin_headers,
                        json={"name": "priv", "type": "webhook", "config": {"url": bad}})
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked", (bad, r.text)
    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "pub", "type": "webhook", "config": {"url": "https://hooks.example.com/ndr"}})
    assert r.status_code == 201, r.text
    # SMTP hosts may be private (no SSRF check on email)
    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "mail", "type": "email",
                          "config": {"smtp_host": "10.0.0.9", "smtp_port": 587, "from_addr": "ndr@example.com",
                                     "to_addrs": "soc@example.com, oncall@example.com", "use_tls": True,
                                     "username": "ndr", "password": "p@ss"}})
    assert r.status_code == 201, r.text
    mail = r.json()
    assert mail["config"]["password"] == "***" and mail["has_config_secret"] is True
    assert mail["config"]["to_addrs"] == ["soc@example.com", "oncall@example.com"]


def test_channel_type_config_persistence(client, admin_headers):
    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "fs", "type": "feishu", "config": {"webhook_url": FEISHU_URL, "secret": "fs-secret", "mention_all": True}})
    assert r.status_code == 201, r.text
    fs = r.json()
    assert fs["config"]["secret"] == "***" and fs["has_config_secret"] is True
    assert fs["config"]["mention_all"] is True

    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "dt", "type": "dingtalk", "config": {"webhook_url": DING_URL, "secret": "dt-secret", "keyword": "NDR", "at_mobiles": ["13800138000"], "at_all": False}})
    assert r.status_code == 201, r.text
    dt = r.json()
    assert dt["config"]["secret"] == "***" and dt["config"]["keyword"] == "NDR"
    assert dt["config"]["at_mobiles"] == ["13800138000"]

    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "wh", "type": "webhook",
                          "config": {"url": "https://hooks.example.com/hook", "method": "put", "headers": {"X-Token": "abc"},
                                     "body_template": {"msg": "{{title}}", "sev": "{{severity}}"},
                                     "signing_secret": "whsec", "timeout_seconds": 8}})
    assert r.status_code == 201, r.text
    wh = r.json()
    assert wh["config"]["signing_secret"] == "***" and wh["has_config_secret"] is True
    assert wh["config"]["method"] == "PUT" and wh["config"]["body_template"] == {"msg": "{{title}}", "sev": "{{severity}}"}
    assert wh["config"]["timeout_seconds"] == 8

    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "fs-plain", "type": "feishu", "config": {"webhook_url": FEISHU_URL}})
    assert r.status_code == 201
    assert r.json()["has_config_secret"] is False and r.json()["config"] == {"webhook_url": FEISHU_URL}
    # name uniqueness is case-sensitive exact / whitespace normalized
    r = client.post(N + "/channels", headers=admin_headers, json={"name": "  fs  ", "type": "feishu", "config": {"webhook_url": FEISHU_URL}})
    assert r.status_code == 409


# ---------------------------------------------------------------------------
# Channel test endpoint
# ---------------------------------------------------------------------------
def test_channel_test_success_failure_disabled(client, admin_headers, viewer_headers, fake_http, db_session):
    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "hook", "type": "webhook", "config": {"url": "https://hooks.example.com/ndr", "signing_secret": "s"}})
    ch = r.json()
    cid = ch["id"]

    r = client.post(N + "/channels/" + str(cid) + "/test", headers=admin_headers)
    assert r.status_code == 200, r.text
    res = r.json()
    assert res["ok"] is True and res["status"] == "ok" and res["message"] == "测试消息已发送"
    assert res["latency_ms"] >= 0 and res["delivery_id"]
    assert len(fake_http.calls) == 1
    call = fake_http.calls[0]
    assert call["method"] == "POST" and call["url"] == "https://hooks.example.com/ndr"
    # raw signed delivery: signature computed over timestamp + "." + raw body
    raw = call["data"]
    ts = call["headers"]["X-NDR-Timestamp"]
    assert call["headers"]["X-NDR-Signature"] == "sha256=" + hmac.new(b"s", ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    doc = json.loads(raw.decode("utf-8"))
    assert "通知渠道测试" in doc["title"] and "溯澜 NDR" in doc["text"]
    # last_test_* and a test delivery record
    r = client.get(N + "/channels/" + str(cid), headers=admin_headers)
    assert r.json()["last_test_status"] == "ok" and r.json()["last_test_at"].endswith("Z")
    r = client.get(N + "/deliveries", headers=admin_headers, params={"event_type": "test"})
    assert r.status_code == 200
    d = r.json()["items"][0]
    assert d["status"] == "sent" and d["ref_type"] == "channel" and str(d["ref_id"]) == str(cid)
    assert d["route_id"] is None and d["attempts"] == 1 and d["response_code"] == 200
    assert d["sent_at"].endswith("Z")

    # failure (HTTP 500) -> endpoint still 200 with ok False; delivery retrying
    fake_http.status_code = 500
    fake_http.body = "upstream boom"
    r = client.post(N + "/channels/" + str(cid) + "/test", headers=admin_headers)
    assert r.status_code == 200
    res = r.json()
    assert res["ok"] is False and res["status"] == "failed"
    assert "HTTP 500" in res["message"]
    r = client.get(N + "/channels/" + str(cid), headers=admin_headers)
    assert r.json()["last_test_status"] == "failed" and "HTTP 500" in r.json()["last_test_message"]
    d = client.get(N + "/deliveries/" + str(res["delivery_id"]), headers=admin_headers).json()
    assert d["attempts"] == 1 and d["status"] == "retrying"
    assert d["next_retry_at"] and d["response_code"] == 500

    # platform-level error body (errcode != 0) counts as failure
    r = client.post(N + "/channels", headers=admin_headers,
                    json={"name": "wc", "type": "wecom", "config": {"webhook_url": WECOM_URL}})
    wcid = r.json()["id"]
    fake_http.status_code = 200
    fake_http.body = '{"errcode": 93000, "errmsg": "invalid webhook url"}'
    r = client.post(N + "/channels/" + str(wcid) + "/test", headers=admin_headers)
    res = r.json()
    assert res["ok"] is False and "平台返回错误码 93000" in res["message"] and "invalid webhook url" in res["message"]

    # network error -> failed, no 5xx
    fake_http.raise_exc = ConnectionError("connection refused")
    r = client.post(N + "/channels/" + str(wcid) + "/test", headers=admin_headers)
    assert r.status_code == 200 and r.json()["ok"] is False
    assert "connection refused" in r.json()["message"]
    fake_http.raise_exc = None

    # disabled channel -> skipped, no network call
    calls_before = len(fake_http.calls)
    client.patch(N + "/channels/" + str(cid), headers=admin_headers, json={"enabled": False})
    r = client.post(N + "/channels/" + str(cid) + "/test", headers=admin_headers)
    res = r.json()
    assert res["ok"] is False and res["status"] == "skipped" and "已停用" in res["message"]
    assert len(fake_http.calls) == calls_before
    r = client.get(N + "/channels/" + str(cid), headers=admin_headers)
    assert r.json()["last_test_status"] == "skipped"

    # permissions / 404
    r = client.post(N + "/channels/" + str(cid) + "/test", headers=viewer_headers)
    assert r.status_code == 403
    r = client.post(N + "/channels/99999/test", headers=admin_headers)
    assert r.status_code == 404


# ---------------------------------------------------------------------------
# Platform payload & signature (pure builders)
# ---------------------------------------------------------------------------
def test_wecom_payload_and_signature():
    cfg = {"webhook_url": WECOM_URL, "secret": "SEC-wecom", "msg_type": "markdown"}
    url, body = nch.build_wecom_request(cfg, "标题", "告警正文")
    parts = urlsplit(url)
    q = parse_qs(parts.query)
    assert parts.scheme == "https" and parts.netloc == "qyapi.weixin.qq.com" and parts.path == "/cgi-bin/webhook/send"
    assert q["key"] == ["693a91f6-7xxx"]
    ts = q["timestamp"][0]
    assert ts.isdigit() and len(ts) == 13
    expected = base64.b64encode(hmac.new(b"SEC-wecom", f"{ts}\nSEC-wecom".encode(), hashlib.sha256).digest()).decode()
    assert q["sign"][0] == expected
    assert body == {"msgtype": "markdown", "markdown": {"content": "告警正文"}}

    # text mode + mention mobiles
    cfg2 = {"webhook_url": WECOM_URL, "msg_type": "text", "mention_mobiles": ["13800138000", "13900139000"]}
    url2, body2 = nch.build_wecom_request(cfg2, "T", "hello")
    assert url2 == WECOM_URL  # no secret -> no signature query
    assert body2["msgtype"] == "text"
    assert body2["text"]["content"] == "hello\n<@13800138000> <@13900139000>"


def test_dingtalk_payload_and_signature():
    cfg = {"webhook_url": DING_URL, "secret": "SEC-ding", "keyword": "溯澜", "at_mobiles": ["13800138000"], "at_all": True}
    url, body = nch.build_dingtalk_request(cfg, "告警标题", "源 1.2.3.4 命中规则")
    parts = urlsplit(url)
    q = parse_qs(parts.query)
    assert parts.netloc == "oapi.dingtalk.com" and q["access_token"] == ["abc"]
    ts = q["timestamp"][0]
    assert ts.isdigit() and len(ts) == 13
    expected = base64.b64encode(hmac.new(b"SEC-ding", f"{ts}\nSEC-ding".encode(), hashlib.sha256).digest()).decode()
    assert q["sign"][0] == expected
    assert body["msgtype"] == "markdown"
    assert body["markdown"]["title"] == "告警标题"
    text = body["markdown"]["text"]
    assert text.startswith("【溯澜】") and "源 1.2.3.4 命中规则" in text and "@13800138000" in text
    assert body["at"] == {"atMobiles": ["13800138000"], "isAtAll": True}

    # keyword already present is not duplicated; no secret -> no timestamp/sign query
    cfg2 = {"webhook_url": DING_URL, "keyword": "溯澜"}
    url2, body2 = nch.build_dingtalk_request(cfg2, "T", "【溯澜】已有")
    assert url2 == DING_URL and body2["markdown"]["text"].count("【溯澜】") == 1
    assert body2["at"] == {"atMobiles": [], "isAtAll": False}


def test_feishu_payload_and_signature():
    cfg = {"webhook_url": FEISHU_URL, "secret": "SEC-feishu", "keyword": "NDR", "mention_all": True}
    url, body = nch.build_feishu_request(cfg, "标题", "告警正文")
    assert url == FEISHU_URL
    ts = body["timestamp"]
    assert ts.isdigit() and len(ts) == 10
    string_to_sign = f"{ts}\nSEC-feishu"
    expected = base64.b64encode(hmac.new(string_to_sign.encode(), digestmod=hashlib.sha256).digest()).decode()
    assert body["sign"] == expected
    assert body["msg_type"] == "text"
    content = body["content"]["text"]
    assert content.startswith('<at user_id="all">所有人</at> ')
    assert "【NDR】告警正文" in content

    # without secret / keyword / mention_all
    url2, body2 = nch.build_feishu_request({"webhook_url": FEISHU_URL}, "T", "plain")
    assert url2 == FEISHU_URL
    assert set(body2) == {"msg_type", "content"} and body2["content"]["text"] == "plain"


def test_webhook_payload_signing_and_custom_template():
    cfg = {"url": "https://hooks.example.com/x", "method": "put", "headers": {"X-Custom": "1"},
           "body_template": {"event": "{{event_type}}", "msg": "{{title}} | {{summary}}", "sev": "{{severity}}",
                             "raw": "{{payload}}"},
           "signing_secret": "whsec"}
    payload = {"severity": "high", "event_type": "alert.created", "summary": "S", "src_ip": "1.2.3.4"}
    url, method, headers, raw = nch.build_webhook_request(cfg, "T1", "text body", payload)
    assert url == "https://hooks.example.com/x" and method == "PUT"
    assert headers["X-Custom"] == "1"
    ts = headers["X-NDR-Timestamp"]
    assert ts.isdigit() and len(ts) == 10
    assert headers["X-NDR-Signature"] == "sha256=" + hmac.new(b"whsec", ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    doc = json.loads(raw.decode("utf-8"))
    assert doc["event"] == "alert.created" and doc["msg"] == "T1 | S" and doc["sev"] == "high"
    assert json.loads(doc["raw"]) == payload

    # default body
    url2, method2, headers2, raw2 = nch.build_webhook_request({"url": "https://hooks.example.com/x"}, "T", "B", payload)
    assert method2 == "POST" and "X-NDR-Signature" not in headers2
    doc2 = json.loads(raw2.decode("utf-8"))
    assert doc2 == {"title": "T", "text": "B", "payload": payload}

    # string template body is sent as-is rendered
    cfg3 = {"url": "https://hooks.example.com/x", "body_template": "title={{title}};sev={{severity}};n={{payload}}"}
    _, _, headers3, raw3 = nch.build_webhook_request(cfg3, "TT", "BB", {"severity": "low", "summary": "SS"})
    text3 = raw3.decode("utf-8")
    assert "title=TT;sev=low;n=" in text3 and '"severity": "low"' in text3


# ---------------------------------------------------------------------------
# send_channel unit tests (HTTP mocked / SMTP mocked)
# ---------------------------------------------------------------------------
def test_send_channel_http_family_with_fake_http(fake_http):
    res = nch.send_channel("wecom", {"webhook_url": WECOM_URL, "secret": "k"}, "T", "B")
    assert res.ok is True and res.status_code == 200 and res.error is None
    assert len(fake_http.calls) == 1
    call = fake_http.calls[0]
    assert call["method"] == "POST" and call["url"].startswith(WECOM_URL + "&timestamp=")
    assert "sign=" in call["url"]
    assert call["json"]["msgtype"] == "markdown" and call["json"]["markdown"]["content"] == "B"

    # platform errcode -> failure with message
    fake_http.body = '{"errcode": 310000, "errmsg": "sign not match"}'
    res = nch.send_channel("wecom", {"webhook_url": WECOM_URL}, "T", "B")
    assert res.ok is False and "310000" in res.error and "sign not match" in res.error

    # non-2xx
    fake_http.status_code = 503
    fake_http.body = "unavailable"
    res = nch.send_channel("dingtalk", {"webhook_url": DING_URL}, "T", "B")
    assert res.ok is False and res.status_code == 503 and "HTTP 503" in res.error

    # exception never propagates
    fake_http.raise_exc = TimeoutError("read timed out")
    res = nch.send_channel("feishu", {"webhook_url": FEISHU_URL}, "T", "B")
    assert res.ok is False and "read timed out" in res.error

    # generic webhook sends raw bytes with signed headers
    fake_http.raise_exc = None
    fake_http.status_code = 202
    fake_http.body = "accepted"
    res = nch.send_channel("webhook", {"url": "https://hooks.example.com/x", "signing_secret": "s"},
                           "T", "B", {"event_type": "alert.created", "severity": "high"})
    assert res.ok is True and res.status_code == 202 and res.response_body == "accepted"
    call = fake_http.calls[-1]
    assert isinstance(call["data"], bytes) and call["json"] is None
    assert call["headers"]["X-NDR-Signature"].startswith("sha256=")

    # unknown channel type
    res = nch.send_channel("pigeon", {}, "T", "B")
    assert res.ok is False and "不支持" in res.error


class FakeSMTP:
    instances = []
    fail_on_send = False
    fail_on_login = False

    def __init__(self, host, port, timeout=None):
        self.host, self.port, self.timeout = host, port, timeout
        self.calls = []
        FakeSMTP.instances.append(self)

    def ehlo(self):
        self.calls.append("ehlo")

    def starttls(self):
        self.calls.append("starttls")

    def login(self, user, password):
        if FakeSMTP.fail_on_login:
            raise nch.smtplib.SMTPAuthenticationError(535, b"auth failed")
        self.calls.append(("login", user, password))

    def send_message(self, msg, from_addr=None, to_addrs=None):
        if FakeSMTP.fail_on_send:
            raise ConnectionResetError("connection reset by peer")
        self.calls.append(("send", msg["Subject"], msg["From"], list(to_addrs or []), msg.get_content().strip()))

    def quit(self):
        self.calls.append("quit")


def test_send_email_with_fake_smtp(monkeypatch):
    FakeSMTP.instances = []
    FakeSMTP.fail_on_send = False
    FakeSMTP.fail_on_login = False
    monkeypatch.setattr(nch.smtplib, "SMTP", FakeSMTP)
    monkeypatch.setattr(nch.smtplib, "SMTP_SSL", FakeSMTP)

    cfg = {"smtp_host": "10.0.0.9", "smtp_port": 587, "username": "ndr", "password": "pw",
           "from_addr": "ndr@example.com", "to_addrs": ["soc@example.com"], "use_tls": True}
    res = nch.send_channel("email", cfg, "告警标题", "正文内容", {"summary": "S"})
    assert res.ok is True and res.response_body == "smtp accepted"
    inst = FakeSMTP.instances[0]
    assert inst.host == "10.0.0.9" and inst.port == 587
    assert inst.calls[0] == "ehlo" and "starttls" in inst.calls
    assert ("login", "ndr", "pw") in inst.calls
    send_call = [c for c in inst.calls if isinstance(c, tuple) and c[0] == "send"][0]
    assert send_call[1] == "告警标题" and send_call[2] == "ndr@example.com"
    assert send_call[3] == ["soc@example.com"] and "正文内容" in send_call[4]

    # SSL mode: default port 465, no starttls
    cfg_ssl, _ = nch.validate_config("email", {"smtp_host": "smtp.example.com", "from_addr": "ndr@example.com",
                                                "to_addrs": ["a@b.com"], "use_ssl": True})
    assert cfg_ssl["smtp_port"] == 465
    res = nch.send_channel("email", cfg_ssl, "T", "B")
    assert res.ok is True
    inst2 = FakeSMTP.instances[-1]
    assert inst2.port == 465 and "starttls" not in inst2.calls and ("login" not in str(inst2.calls))

    # SMTP failure -> ok False, never raises
    FakeSMTP.fail_on_send = True
    res = nch.send_channel("email", cfg, "T", "B")
    assert res.ok is False and "SMTP 发送失败" in res.error and "connection reset" in res.error
    FakeSMTP.fail_on_send = False
    FakeSMTP.fail_on_login = True
    res = nch.send_channel("email", cfg, "T", "B")
    assert res.ok is False and "SMTP 发送失败" in res.error


# ---------------------------------------------------------------------------
# Real local HTTP server: exercise the actual requests-based sender
# ---------------------------------------------------------------------------
def test_send_channel_real_local_http_server(local_server, monkeypatch):
    # The local test server lives on 127.0.0.1; bypass the outbound SSRF guard for
    # this transport-level test only (guard itself is covered by test_channel_ssrf_protection).
    monkeypatch.setattr(nch, "check_outbound_url", lambda *a, **k: None)
    base = local_server["url"]
    # generic signed webhook
    cfg = {"url": base + "/hook", "signing_secret": "local-secret", "headers": {"X-Env": "test"}}
    res = nch.send_channel("webhook", cfg, "本地测试", "正文", {"event_type": "test", "severity": "high"})
    assert res.ok is True and res.status_code == 200
    rec = local_server["records"][-1]
    assert rec["method"] == "POST" and rec["path"] == "/hook"
    assert rec["headers"]["x-env"] == "test"
    ts = rec["headers"]["x-ndr-timestamp"]
    expected = "sha256=" + hmac.new(b"local-secret", ts.encode() + b"." + rec["body"], hashlib.sha256).hexdigest()
    assert rec["headers"]["x-ndr-signature"] == expected
    assert json.loads(rec["body"].decode("utf-8"))["title"] == "本地测试"

    # wecom signed URL reaches the server with verifiable query signature
    res = nch.send_channel("wecom", {"webhook_url": base + "/wecom", "secret": "wecom-secret"}, "T", "企微正文")
    assert res.ok is True
    rec = local_server["records"][-1]
    parts = urlsplit(rec["path"])
    q = parse_qs(parts.query)
    ts2 = q["timestamp"][0]
    expected2 = base64.b64encode(hmac.new(b"wecom-secret", f"{ts2}\nwecom-secret".encode(), hashlib.sha256).digest()).decode()
    assert q["sign"][0] == expected2
    body = json.loads(rec["body"].decode("utf-8"))
    assert body["msgtype"] == "markdown" and body["markdown"]["content"] == "企微正文"

    # dingtalk unsigned body check
    res = nch.send_channel("dingtalk", {"webhook_url": base + "/ding", "keyword": "NDR", "at_mobiles": ["13800138000"]}, "T", "正文")
    assert res.ok is True
    rec = local_server["records"][-1]
    body = json.loads(rec["body"].decode("utf-8"))
    assert body["markdown"]["text"].startswith("【NDR】正文") and "@13800138000" in body["markdown"]["text"]

    # feishu signed body check
    res = nch.send_channel("feishu", {"webhook_url": base + "/fs", "secret": "fs-secret"}, "T", "飞书正文")
    assert res.ok is True
    rec = local_server["records"][-1]
    body = json.loads(rec["body"].decode("utf-8"))
    string_to_sign = f"{body['timestamp']}\nfs-secret"
    assert body["sign"] == base64.b64encode(hmac.new(string_to_sign.encode(), digestmod=hashlib.sha256).digest()).decode()
    assert body["content"]["text"] == "飞书正文"

    # platform error response over real HTTP
    local_server["state"]["code"] = 200
    local_server["state"]["body"] = b'{"errcode": 40001, "errmsg": "invalid credential"}'
    res = nch.send_channel("wecom", {"webhook_url": base + "/wecom"}, "T", "B")
    assert res.ok is False and "40001" in res.error and "invalid credential" in res.error

    local_server["state"]["code"] = 502
    local_server["state"]["body"] = b"bad gateway"
    res = nch.send_channel("webhook", {"url": base + "/hook"}, "T", "B")
    assert res.ok is False and res.status_code == 502 and "HTTP 502" in res.error
