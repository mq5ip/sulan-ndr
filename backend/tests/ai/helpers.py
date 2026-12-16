"""Shared helpers for the AI domain tests."""
from __future__ import annotations

import json
import time
import uuid

from sqlalchemy import select

from app.core import SessionLocal, update_settings
from app.domains.ai import providers as providers_mod
from app.models.ai import AiProvider
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.incident import Incident

B = "/api/v1/ai"
OPENAI = "https://api.example.com/v1"


def apply_settings(pairs):
    db = SessionLocal()
    try:
        update_settings(db, pairs)
        db.commit()
    finally:
        db.close()


def audit_rows(prefix="ai."):
    db = SessionLocal()
    try:
        rows = db.execute(select(AuditLog).where(AuditLog.action.like(prefix + "%")).order_by(AuditLog.id.asc())).scalars().all()
        return [(r.action, r.outcome, r.actor_type) for r in rows]
    finally:
        db.close()


def audit_actions(prefix="ai."):
    return [a for a, _o, _t in audit_rows(prefix)]


def make_alert(db, **kw):
    uid = kw.pop("alert_uid", None) or ("ALT-AI-" + uuid.uuid4().hex[:10])
    defaults = dict(
        alert_uid=uid,
        title="SSH 暴力破解尝试",
        description="检测到来自 203.0.113.9 的多次 SSH 登录失败",
        severity="high",
        confidence=0.85,
        status="new",
        source="ids",
        engine="suricata",
        alert_type="brute_force",
        src_ip="203.0.113.9",
        src_port=51234,
        dst_ip="10.1.2.3",
        dst_port=22,
        protocol="TCP",
        kill_chain_phase="exploitation",
        mitre_tactic="Credential Access",
        evidence={"attempts": 12},
    )
    defaults.update(kw)
    row = Alert(**defaults)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def make_incident(db, **kw):
    uid = kw.pop("incident_uid", None) or ("INC-AI-" + uuid.uuid4().hex[:10])
    defaults = dict(
        incident_uid=uid,
        title="疑似横向移动攻击事件",
        summary="内网主机 10.1.2.3 出现异常 SMB 扫描与凭据尝试",
        severity="high",
        status="open",
        priority="high",
        risk_score=78.0,
        confidence=0.8,
        attack_type="lateral_movement",
        attack_stage="exploitation",
        src_ip="203.0.113.9",
        dst_ip="10.1.2.3",
        alert_count=0,
    )
    defaults.update(kw)
    row = Incident(**defaults)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


class FakeHttp:
    """Mock for providers.http_request. lines may be a list or a callable returning an iterable."""

    def __init__(self, status_code=200, body=None, lines=None, raise_exc=None):
        self.status_code = status_code
        self.body = body
        self.lines = lines
        self.raise_exc = raise_exc
        self.calls = []

    def __call__(self, method, url, *, headers=None, json_body=None, timeout=30.0, stream=False, allow_local=False, allow_private=False):
        self.calls.append({"method": method, "url": url, "headers": dict(headers or {}), "json": json_body, "timeout": timeout, "stream": stream, "allow_local": allow_local, "allow_private": allow_private})
        if self.raise_exc is not None:
            raise self.raise_exc
        text = self.body if isinstance(self.body, str) else json.dumps(self.body if self.body is not None else {})
        lines = self.lines
        if callable(lines) and not isinstance(lines, (list, tuple)):
            lines = lines()
        return providers_mod.HttpResp(self.status_code, text, lines=lines)


def completion_body(content, model="gpt-x", prompt_tokens=11, completion_tokens=7):
    return {
        "model": model,
        "choices": [{"message": {"content": content}}],
        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens, "total_tokens": prompt_tokens + completion_tokens},
    }


def sse_delta(piece, model="gpt-x"):
    return "data: " + json.dumps({"model": model, "choices": [{"delta": {"content": piece}}]}, ensure_ascii=False)


def create_provider(client, headers, **kw):
    body = {"name": kw.pop("name", "ai-test-provider")}
    body.update(kw)
    return client.post(B + "/providers", json=body, headers=headers)


def create_remote(client, headers, **kw):
    body = dict(name=kw.pop("name", "remote-ai"), provider_type="openai_compatible", base_url=kw.pop("base_url", OPENAI), model=kw.pop("model", "gpt-x"), api_key=kw.pop("api_key", "sk-test-key"), max_retries=kw.pop("max_retries", 0))
    body.update(kw)
    r = client.post(B + "/providers", json=body, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()


def wait_until(pred, timeout=3.0, interval=0.02):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(interval)
    return bool(pred())


def provider_row(provider_id):
    db = SessionLocal()
    try:
        return db.get(AiProvider, provider_id)
    finally:
        db.close()


def parse_sse(text):
    events = []
    for line in text.splitlines():
        s = line.strip()
        if s.startswith("data:"):
            events.append(json.loads(s[5:].strip()))
    return events
