"""T53: AI provider private-network opt-in (allow_private) and loopback (allow_local).

Covers configuration-time and send-time SSRF behaviour of the AI provider
outbound path. No test performs a real network call: requests.request and
providers.http_request are monkeypatched where needed.
"""
from __future__ import annotations

import ipaddress
import json

import pytest
from sqlalchemy import select

from app.core import SessionLocal
from app.core import outbound as outbound_mod
from app.core.errors import ValidationAppError
from app.domains.ai import providers as providers_mod
from app.models.ai import AiProvider
from app.models.auth import AuditLog

B = "/api/v1/ai"


@pytest.fixture(autouse=True)
def _reset_limits():
    providers_mod.reset_rate_limits()
    yield
    providers_mod.reset_rate_limits()


class FakeHttp:
    def __init__(self, status_code=200, body=None, lines=None, raise_exc=None):
        self.status_code = status_code
        self.body = body
        self.lines = lines
        self.raise_exc = raise_exc
        self.calls = []

    def __call__(
        self,
        method,
        url,
        *,
        headers=None,
        json_body=None,
        timeout=30.0,
        stream=False,
        allow_local=False,
        allow_private=False,
    ):
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers or {}),
                "json": json_body,
                "timeout": timeout,
                "stream": stream,
                "allow_local": allow_local,
                "allow_private": allow_private,
            }
        )
        if self.raise_exc is not None:
            raise self.raise_exc
        text = self.body if isinstance(self.body, str) else json.dumps(self.body if self.body is not None else {})
        return providers_mod.HttpResp(self.status_code, text, lines=self.lines)


def _create(client, headers, **kw):
    body = {"name": kw.pop("name", "ai-p1"), "provider_type": kw.pop("provider_type", "openai_compatible")}
    body.update(kw)
    return client.post(B + "/providers", json=body, headers=headers)


def _audit_details(action):
    db = SessionLocal()
    try:
        rows = db.execute(select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.id.asc())).scalars().all()
        return [dict(r.detail or {}) for r in rows]
    finally:
        db.close()


PRIVATE_URLS = [
    "http://192.168.10.5:8000/v1",
    "http://10.20.30.8:8000/v1",
    "http://172.16.5.4:8000/v1",
    "http://172.31.255.1/v1",
    "http://100.64.10.2:8000/v1",
    "http://100.127.255.1/v1",
    "http://[fd00::1]:8000/v1",
    "http://[fc12::5]:8000/v1",
]


def test_private_ranges_require_allow_private(client, admin_headers, analyst_headers):
    for i, url in enumerate(PRIVATE_URLS):
        r = _create(client, admin_headers, name="p-block-" + str(i), base_url=url, model="qwen2.5:14b", max_retries=0)
        assert r.status_code == 422, (url, r.text)
        err = r.json()["error"]
        assert err["code"] == "VALIDATION_ERROR"
        assert err["details"].get("reason") == "ssrf_blocked", (url, err)
        assert err["details"].get("field") == "base_url"

        # allow_local never unlocks private networks
        r = _create(
            client, admin_headers, name="p-local-only-" + str(i), base_url=url, model="q", config={"allow_local": True}
        )
        assert r.status_code == 422, (url, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"

        # explicit allow_private creates a keyless-capable provider
        r = _create(
            client, admin_headers, name="p-ok-" + str(i), base_url=url, model="qwen2.5:14b", config={"allow_private": True}
        )
        assert r.status_code == 201, (url, r.text)
        p = r.json()
        assert p["config"]["allow_private"] is True
        assert p["base_url"] == url
        assert p["model"] == "qwen2.5:14b"
        assert p["has_api_key"] is False
        assert "api_key" not in p
        assert p["is_available"] is True
        assert p["enabled"] is True

    # default selection follows the first created provider (private, keyless)
    st = client.get(B + "/status", headers=admin_headers)
    assert st.status_code == 200
    body = st.json()
    assert body["mode"] == "remote"
    assert body["degraded"] is False
    assert body["default_provider"]["name"] == "p-ok-0"
    assert body["default_provider"]["is_default"] is True
    assert len(body["providers"]) == len(PRIVATE_URLS)
    assert all(item["is_available"] for item in body["providers"])

    details = _audit_details("ai.provider.create")
    assert len(details) == len(PRIVATE_URLS)
    assert all(d.get("allow_private") is True and d.get("allow_local") is False for d in details)

    # local provider with a private base_url follows the same allow_private gate
    r = _create(client, admin_headers, name="lp-block", provider_type="local", base_url="http://10.1.2.3:8080")
    assert r.status_code == 422 and r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    r = _create(
        client, admin_headers, name="lp-ok", provider_type="local", base_url="http://10.1.2.3:8080", config={"allow_private": True}
    )
    assert r.status_code == 201, r.text

    # provider management stays admin-only
    r = client.post(
        B + "/providers",
        json={
            "name": "analyst-priv",
            "provider_type": "openai_compatible",
            "base_url": "http://192.168.10.5:8000/v1",
            "model": "m",
            "config": {"allow_private": True},
        },
        headers=analyst_headers,
    )
    assert r.status_code == 403


ALWAYS_BLOCKED_URLS = [
    "http://169.254.169.254/latest/meta-data",
    "http://100.100.100.200/latest/meta-data",
    "http://[fd00:ec2::254]/latest",
    "http://169.254.10.20/v1",
    "http://[fe80::1]/v1",
    "http://metadata.google.internal/computeMetadata/v1",
    "http://metadata.goog/v1",
    "http://metadata/v1",
    "http://instance-data/v1",
    "http://0.0.0.0:8000/v1",
    "http://[::]:8000/v1",
    "http://224.0.0.1:8000/v1",
    "http://240.0.0.1:8000/v1",
]


def test_metadata_and_reserved_always_blocked_even_with_allow_flags(client, admin_headers):
    for i, url in enumerate(ALWAYS_BLOCKED_URLS):
        r = _create(client, admin_headers, name="meta-default-" + str(i), base_url=url, model="m")
        assert r.status_code == 422, (url, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked", (url, r.text)

        r = _create(
            client,
            admin_headers,
            name="meta-open-" + str(i),
            base_url=url,
            model="m",
            config={"allow_local": True, "allow_private": True},
        )
        assert r.status_code == 422, (url, r.text)
        err = r.json()["error"]
        assert err["details"].get("reason") == "ssrf_blocked", (url, err)
        assert "SSRF" in err["message"] or "已拒绝" in err["message"]
    assert _audit_details("ai.provider.create") == []


LOOPBACK_URLS = [
    "http://127.0.0.1:11434/v1",
    "http://127.8.8.8:8000/v1",
    "http://localhost:11434/v1",
    "http://LOCALHOST:11434/v1",
    "http://localhost.:11434/v1",
    "http://[::1]:11434/v1",
]


def test_loopback_requires_allow_local_not_allow_private(client, admin_headers):
    for i, url in enumerate(LOOPBACK_URLS):
        r = _create(client, admin_headers, name="lo-default-" + str(i), base_url=url, model="qwen2.5:7b")
        assert r.status_code == 422, (url, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"

        # allow_private must not substitute for allow_local
        r = _create(
            client, admin_headers, name="lo-priv-only-" + str(i), base_url=url, model="qwen2.5:7b", config={"allow_private": True}
        )
        assert r.status_code == 422, (url, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"

        r = _create(
            client, admin_headers, name="lo-local-" + str(i), base_url=url, model="qwen2.5:7b", config={"allow_local": True}
        )
        assert r.status_code == 201, (url, r.text)
        p = r.json()
        assert p["config"] == {"allow_local": True}
        assert p["is_available"] is True
        assert p["has_api_key"] is False
        assert p["base_url"] == url

        # both flags together are accepted as well
        r = _create(
            client,
            admin_headers,
            name="lo-both-" + str(i),
            base_url=url,
            model="qwen2.5:7b",
            config={"allow_local": True, "allow_private": True},
        )
        assert r.status_code == 201, (url, r.text)
        assert r.json()["config"] == {"allow_local": True, "allow_private": True}

    # non-boolean flag values are rejected with a readable 422
    for key in ("allow_local", "allow_private"):
        for bad in ("true", "false", 1, 0, None, [], {}):
            r = _create(
                client,
                admin_headers,
                name="bad-flag-" + key,
                base_url="https://api.example.com/v1",
                model="m",
                config={key: bad},
            )
            assert r.status_code == 422, (key, bad, r.text)
            err = r.json()["error"]
            assert err["code"] == "VALIDATION_ERROR"
            details = err["details"]
            assert isinstance(details, list) and any(d.get("field") == "config." + key for d in details), err
            text = json.dumps(err, ensure_ascii=False)
            assert "布尔" in text and ("config." + key) in text

    # PATCH validation + persistence semantics
    p = _create(
        client, admin_headers, name="patch-priv", base_url="http://10.9.8.7:8000/v1", model="qwen", config={"allow_private": True}
    ).json()
    pid = p["id"]
    r = client.patch(B + "/providers/" + str(pid), json={"config": {"allow_private": "yes"}}, headers=admin_headers)
    assert r.status_code == 422
    assert "布尔" in r.text and "config.allow_private" in r.text
    assert client.get(B + "/providers/" + str(pid), headers=admin_headers).json()["config"] == {"allow_private": True}

    # removing allow_private re-validates the existing private base_url -> rejected
    r = client.patch(B + "/providers/" + str(pid), json={"config": {"allow_private": None}}, headers=admin_headers)
    assert r.status_code == 422, r.text
    assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    r = client.patch(B + "/providers/" + str(pid), json={"config": {"allow_private": False}}, headers=admin_headers)
    assert r.status_code == 422, r.text
    assert client.get(B + "/providers/" + str(pid), headers=admin_headers).json()["config"] == {"allow_private": True}

    # a patch combining base_url and config is validated after merging
    r = client.patch(
        B + "/providers/" + str(pid),
        json={"base_url": "http://10.1.1.1:8000/v1", "config": {"allow_local": True}},
        headers=admin_headers,
    )
    assert r.status_code == 200, r.text
    got = r.json()
    assert got["base_url"] == "http://10.1.1.1:8000/v1"
    assert got["config"] == {"allow_private": True, "allow_local": True}


def test_dns_names_resolved_every_address_checked(client, admin_headers, monkeypatch):
    table = {
        "llm.sulan.mock": ["10.20.30.40"],
        "llm6.sulan.mock": ["fd12::5"],
        "mixed.sulan.mock": ["93.184.216.34", "192.168.1.9"],
        "meta.sulan.mock": ["169.254.169.254"],
        "public.sulan.mock": ["93.184.216.34"],
    }

    def fake_resolve(host, port):
        return [ipaddress.ip_address(a) for a in table.get(host, [])]

    monkeypatch.setattr(outbound_mod, "_resolve_host", fake_resolve)

    # name resolving to a private address
    r = _create(client, admin_headers, name="dns-default", base_url="http://llm.sulan.mock:8000/v1", model="m")
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["details"].get("reason") == "ssrf_blocked"
    assert err["details"].get("host") == "llm.sulan.mock"
    r = _create(
        client, admin_headers, name="dns-local-only", base_url="http://llm.sulan.mock:8000/v1", model="m", config={"allow_local": True}
    )
    assert r.status_code == 422 and r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    r = _create(
        client, admin_headers, name="dns-private-ok", base_url="http://llm.sulan.mock:8000/v1", model="m", config={"allow_private": True}
    )
    assert r.status_code == 201, r.text
    assert r.json()["is_available"] is True

    # IPv6 ULA answer
    r = _create(client, admin_headers, name="dns6-default", base_url="http://llm6.sulan.mock/v1", model="m")
    assert r.status_code == 422 and r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    r = _create(client, admin_headers, name="dns6-ok", base_url="http://llm6.sulan.mock/v1", model="m", config={"allow_private": True})
    assert r.status_code == 201, r.text

    # multiple answers: every address is checked (public first, private second)
    r = _create(client, admin_headers, name="dns-mixed-default", base_url="http://mixed.sulan.mock/v1", model="m")
    assert r.status_code == 422 and r.json()["error"]["details"].get("reason") == "ssrf_blocked"
    r = _create(
        client, admin_headers, name="dns-mixed-ok", base_url="http://mixed.sulan.mock/v1", model="m", config={"allow_private": True}
    )
    assert r.status_code == 201, r.text

    # DNS answer pointing at cloud metadata is never allowed
    r = _create(
        client,
        admin_headers,
        name="dns-meta",
        base_url="http://meta.sulan.mock/v1",
        model="m",
        config={"allow_private": True, "allow_local": True},
    )
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["details"].get("reason") == "ssrf_blocked"
    assert "metadata" in err["message"]

    # public answer still passes without any allow flag
    r = _create(client, admin_headers, name="dns-public", base_url="http://public.sulan.mock/v1", model="m")
    assert r.status_code == 201, r.text

    # reserved .internal / .local hostnames stay blocked even with allow_private
    for i, bad in enumerate(("http://llm.internal/v1", "http://llm.local/v1")):
        r = _create(client, admin_headers, name="dns-reserved-" + str(i), base_url=bad, model="m", config={"allow_private": True})
        assert r.status_code == 422, (bad, r.text)
        assert r.json()["error"]["details"].get("reason") == "ssrf_blocked"

    # unresolvable names are tolerated at configuration time (offline installs)
    r = _create(client, admin_headers, name="dns-offline", base_url="http://offline.sulan.mock/v1", model="m")
    assert r.status_code == 201, r.text


def test_send_time_validation_uses_same_allow_flags(admin_headers, monkeypatch):
    recorded = []
    real_check = outbound_mod.check_outbound_url

    def spy_check(url, *, allow_local=False, allow_private=False, field="url", require_https=False):
        recorded.append({"url": url, "allow_local": allow_local, "allow_private": allow_private, "field": field})
        return real_check(url, allow_local=allow_local, allow_private=allow_private, field=field, require_https=require_https)

    monkeypatch.setattr(outbound_mod, "check_outbound_url", spy_check)

    req_calls = []

    class FakeResp:
        status_code = 200
        headers = {"Content-Type": "application/json"}

        def __init__(self):
            self.closed = False

        def iter_content(self, chunk_size=8192):
            yield b'{"ok": true}'

        def close(self):
            self.closed = True

    def fake_request(method, url, **kw):
        req_calls.append({"method": method, "url": url, "kwargs": kw})
        return FakeResp()

    monkeypatch.setattr(providers_mod.requests, "request", fake_request)

    url = "http://10.1.2.3:8000/v1/chat/completions"
    with pytest.raises(ValidationAppError) as exc:
        providers_mod.http_request("POST", url, allow_local=False, allow_private=False)
    assert exc.value.status_code == 422
    assert exc.value.details.get("reason") == "ssrf_blocked"
    assert req_calls == []
    assert recorded[-1]["allow_private"] is False and recorded[-1]["allow_local"] is False

    resp = providers_mod.http_request("POST", url, json_body={"x": 1}, allow_private=True)
    assert resp.status_code == 200
    assert len(req_calls) == 1
    assert req_calls[0]["url"] == url
    assert req_calls[0]["kwargs"]["allow_redirects"] is False
    assert req_calls[0]["kwargs"]["stream"] is True
    assert recorded[-1]["allow_local"] is False and recorded[-1]["allow_private"] is True

    # localhost is normalized to a literal loopback target only when allow_local=True
    resp = providers_mod.http_request("POST", "http://localhost:11434/v1/chat/completions", allow_local=True)
    assert resp.status_code == 200
    assert req_calls[-1]["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert recorded[-1]["allow_local"] is True and recorded[-1]["allow_private"] is False
    with pytest.raises(ValidationAppError) as exc:
        providers_mod.http_request("POST", "http://localhost:11434/v1/chat/completions", allow_private=True)
    assert exc.value.details.get("reason") == "ssrf_blocked"
    assert len(req_calls) == 2

    # explicit IPv6 loopback literal: validated via loopback substitute, request keeps [::1]
    resp = providers_mod.http_request("POST", "http://[::1]:11434/v1/chat/completions", allow_local=True)
    assert resp.status_code == 200
    assert req_calls[-1]["url"] == "http://[::1]:11434/v1/chat/completions"
    assert recorded[-1]["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert recorded[-1]["allow_local"] is True
    with pytest.raises(ValidationAppError):
        providers_mod.http_request("POST", "http://[::1]:11434/v1/chat/completions", allow_private=True)
    assert len(req_calls) == 3

    # send-time DNS resolution: unresolvable names are rejected
    monkeypatch.setattr(outbound_mod, "_resolve_host", lambda host, port: [])
    with pytest.raises(ValidationAppError) as exc:
        providers_mod.http_request("POST", "http://never-resolves.sulan.mock/v1/chat/completions", allow_private=True)
    assert exc.value.details.get("reason") == "ssrf_blocked"
    assert len(req_calls) == 3

    # send-time DNS resolution: private answers obey allow_private with the same rules
    monkeypatch.setattr(outbound_mod, "_resolve_host", lambda host, port: [ipaddress.ip_address("10.1.2.3")])
    with pytest.raises(ValidationAppError) as exc:
        providers_mod.http_request("POST", "http://llm.sulan.mock/v1/chat/completions", allow_local=True)
    assert exc.value.details.get("reason") == "ssrf_blocked"
    providers_mod.http_request("POST", "http://llm.sulan.mock/v1/chat/completions", allow_private=True)
    assert len(req_calls) == 4
    assert req_calls[-1]["url"] == "http://llm.sulan.mock/v1/chat/completions"


def test_config_flags_propagate_to_url_builder_and_provider_calls(client, admin_headers, monkeypatch):
    assert (
        providers_mod.build_completions_url("http://192.168.10.5:8000/v1", {"allow_private": True})
        == "http://192.168.10.5:8000/v1/chat/completions"
    )
    with pytest.raises(ValidationAppError) as exc:
        providers_mod.build_completions_url("http://192.168.10.5:8000/v1", {})
    assert exc.value.details.get("reason") == "ssrf_blocked"
    with pytest.raises(ValidationAppError):
        providers_mod.build_completions_url("http://192.168.10.5:8000/v1", {"allow_local": True})
    assert (
        providers_mod.build_completions_url("http://localhost:11434/v1", {"allow_local": True})
        == "http://localhost:11434/v1/chat/completions"
    )
    # explicit override flags win over config values
    assert (
        providers_mod.build_completions_url("http://10.0.0.2:8000/v1", {}, allow_private=True)
        == "http://10.0.0.2:8000/v1/chat/completions"
    )
    with pytest.raises(ValidationAppError):
        providers_mod.build_completions_url("http://localhost:11434/v1", {"allow_private": True})
    assert (
        providers_mod.build_completions_url(
            "https://api.example.com/v1", {"allow_private": True, "completions_path": "http://10.9.9.9:8000/custom/chat"}
        )
        == "http://10.9.9.9:8000/custom/chat"
    )
    with pytest.raises(ValidationAppError):
        providers_mod.build_completions_url(
            "https://api.example.com/v1", {"allow_local": True, "completions_path": "http://10.9.9.9:8000/custom/chat"}
        )

    # keyless private provider (Ollama / vLLM style)
    r = _create(
        client,
        admin_headers,
        name="ollama-lan",
        base_url="http://192.168.10.5:8000/v1",
        model="qwen2.5:14b",
        config={"allow_private": True},
        max_retries=0,
    )
    assert r.status_code == 201, r.text
    p = r.json()
    assert p["is_available"] is True

    fake = FakeHttp(
        200,
        {
            "model": "qwen2.5:14b",
            "choices": [{"message": {"content": "pong"}}],
            "usage": {"prompt_tokens": 3, "completion_tokens": 1, "total_tokens": 4},
        },
    )
    monkeypatch.setattr(providers_mod, "http_request", fake)

    tr = client.post(B + "/providers/" + str(p["id"]) + "/test", headers=admin_headers)
    assert tr.status_code == 200, tr.text
    tb = tr.json()
    assert tb["ok"] is True and tb["status"] == "ok" and tb["model"] == "qwen2.5:14b"
    call = fake.calls[-1]
    assert call["url"] == "http://192.168.10.5:8000/v1/chat/completions"
    assert call["allow_private"] is True and call["allow_local"] is False
    assert call["stream"] is False
    assert "Authorization" not in call["headers"]

    db = SessionLocal()
    try:
        row = db.get(AiProvider, p["id"])
        assert row is not None
        res = providers_mod.call_provider(row, [{"role": "user", "content": "hi"}], max_tokens=16, temperature=0.0)
        assert res.content == "pong"
        c = fake.calls[-1]
        assert c["allow_private"] is True and c["allow_local"] is False and c["stream"] is False
        assert c["url"] == "http://192.168.10.5:8000/v1/chat/completions"
        assert c["headers"] == {"Content-Type": "application/json", "Accept": "application/json"}

        fake.lines = [
            "data: " + json.dumps({"model": "qwen2.5:14b", "choices": [{"delta": {"content": "po"}}]}),
            "data: " + json.dumps({"model": "qwen2.5:14b", "choices": [{"delta": {"content": "ng"}}]}),
            "data: " + json.dumps({"model": "qwen2.5:14b", "choices": [], "usage": {"prompt_tokens": 5, "completion_tokens": 2}}),
            "data: [DONE]",
        ]
        events = list(providers_mod.stream_provider(row, [{"role": "user", "content": "hi"}], max_tokens=16))
        deltas = [e[1] for e in events if e[0] == "delta"]
        done = [e[1] for e in events if e[0] == "done"]
        assert "".join(deltas) == "pong"
        assert done and done[0]["content"] == "pong" and done[0]["total_tokens"] == 7
        sc = fake.calls[-1]
        assert sc["stream"] is True and sc["allow_private"] is True and sc["allow_local"] is False
        assert sc["url"] == "http://192.168.10.5:8000/v1/chat/completions"
    finally:
        db.close()

    # loopback provider propagates allow_local=True and allow_private=False
    r = _create(
        client,
        admin_headers,
        name="ollama-local",
        base_url="http://localhost:11434/v1",
        model="qwen2.5:7b",
        config={"allow_local": True},
        max_retries=0,
    )
    assert r.status_code == 201, r.text
    lp = r.json()
    tr = client.post(B + "/providers/" + str(lp["id"]) + "/test", headers=admin_headers)
    assert tr.status_code == 200 and tr.json()["ok"] is True, tr.text
    lc = fake.calls[-1]
    assert lc["allow_local"] is True and lc["allow_private"] is False
    assert lc["url"] == "http://localhost:11434/v1/chat/completions"

    # keyless public provider without allow flags stays unavailable and never calls out
    r = _create(client, admin_headers, name="keyless-public", base_url="https://api.example.com/v1", model="gpt-x")
    assert r.status_code == 201, r.text
    kp = r.json()
    assert kp["has_api_key"] is False and kp["is_available"] is False
    before = len(fake.calls)
    tr = client.post(B + "/providers/" + str(kp["id"]) + "/test", headers=admin_headers)
    assert tr.status_code == 200
    tb = tr.json()
    assert tb["ok"] is False and tb["status"] == "failed"
    assert "allow_private" in tb["message"] and "allow_local" in tb["message"]
    assert len(fake.calls) == before


def test_api_key_masked_and_encrypted_for_private_provider(client, admin_headers):
    secret = "sk-private-secret-123"
    r = _create(
        client,
        admin_headers,
        name="ollama-key",
        base_url="http://10.8.8.8:8000/v1",
        model="m",
        api_key=secret,
        config={"allow_private": True},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["has_api_key"] is True
    assert "api_key" not in body
    assert secret not in r.text
    assert body["config"] == {"allow_private": True}

    listed = client.get(B + "/providers", headers=admin_headers)
    assert listed.status_code == 200
    assert secret not in listed.text
    got = client.get(B + "/providers/" + str(body["id"]), headers=admin_headers)
    assert secret not in got.text

    db = SessionLocal()
    try:
        row = db.get(AiProvider, body["id"])
        assert row.api_key and row.api_key.startswith("enc:v1:") and secret not in row.api_key
        audit = db.execute(select(AuditLog)).scalars().all()
        for a in audit:
            assert secret not in json.dumps(a.detail or {}, ensure_ascii=False)
    finally:
        db.close()
