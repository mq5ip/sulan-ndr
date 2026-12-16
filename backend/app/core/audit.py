"""Audit trail helper. Audit failures never break the main request flow."""
from __future__ import annotations

import logging
from typing import Any

from sqlalchemy.orm import Session

from .time import to_iso, utcnow

logger = logging.getLogger("ndr.audit")

_SENSITIVE_KEY_PARTS = (
    "password", "passwd", "secret", "token", "api_key", "apikey", "private_key",
    "authorization", "credential", "auth_token", "cookie",
)
_MASK = "***"


def mask_sensitive(value: Any, depth: int = 0) -> Any:
    """Recursively mask secret-looking keys in audit detail payloads."""
    if depth > 5:
        return "..."
    if isinstance(value, dict):
        masked: dict[str, Any] = {}
        for k, v in value.items():
            key = str(k)
            if any(part in key.lower() for part in _SENSITIVE_KEY_PARTS):
                masked[key] = _MASK
            else:
                masked[key] = mask_sensitive(v, depth + 1)
        return masked
    if isinstance(value, (list, tuple)):
        return [mask_sensitive(v, depth + 1) for v in value[:200]]
    if isinstance(value, str):
        return value if len(value) <= 1000 else value[:1000] + "...(truncated)"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)


def _trusted_proxy_networks() -> list[Any]:
    """Parse NDR_TRUSTED_PROXIES (IPs / CIDRs) into ip_network objects."""
    import ipaddress

    from .config import settings

    nets: list[Any] = []
    for raw in settings.trusted_proxy_list:
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return nets


def _parse_ip(value: str) -> Any:
    import ipaddress

    try:
        ip = ipaddress.ip_address(value.strip().strip("[]").split("%")[0])
    except ValueError:
        return None
    if getattr(ip, "ipv4_mapped", None) is not None:
        return ip.ipv4_mapped
    return ip


def _is_trusted(ip: Any, nets: list[Any]) -> bool:
    return any(ip.version == n.version and ip in n for n in nets)


def client_ip(request: Any) -> str | None:
    """Resolve the client IP from the transport peer and trusted proxy headers.

    X-Forwarded-For is honoured ONLY when the direct peer (request.client.host)
    is a configured trusted proxy. The header is then walked from right to left
    and the first valid address that is not itself a trusted proxy is used.
    Values supplied by untrusted peers are ignored entirely.
    """
    if request is None:
        return None
    try:
        client = getattr(request, "client", None)
        peer_raw = getattr(client, "host", None) if client is not None else None
        peer = _parse_ip(str(peer_raw)) if peer_raw else None
        if peer is None:
            return str(peer_raw)[:64] if peer_raw else None
        nets = _trusted_proxy_networks()
        if not _is_trusted(peer, nets):
            return str(peer_raw)[:64]
        headers = getattr(request, "headers", None) or {}
        xff = headers.get("x-forwarded-for")
        if not xff:
            return str(peer_raw)[:64]
        chain = [p.strip() for p in str(xff).split(",") if p.strip()]
        # Walk right to left; skip entries that are themselves trusted proxies.
        for raw in reversed(chain):
            ip = _parse_ip(raw)
            if ip is None:
                # Malformed entry: stop trusting the chain and fall back to peer.
                return str(peer_raw)[:64]
            if _is_trusted(ip, nets):
                continue
            return str(ip)[:64]
        return str(peer_raw)[:64]
    except Exception:  # pragma: no cover
        pass
    return None


def write_audit(
    db: Session,
    *,
    request: Any = None,
    user: Any = None,
    action: str,
    resource_type: str,
    resource_id: str | int | None = None,
    outcome: str = "success",
    detail: dict[str, Any] | None = None,
    actor_type: str = "user",
    status_code: int | None = None,
    username: str | None = None,
) -> None:
    """Add an AuditLog row to the current transaction (flushed, not committed)."""
    from app.models.auth import AuditLog

    try:
        request_id = None
        method = None
        path = None
        ip = None
        user_agent = None
        state = getattr(request, "state", None) if request is not None else None
        if request is not None:
            request_id = getattr(state, "request_id", None) or request.headers.get("x-request-id")
            method = getattr(request, "method", None)
            path = str(getattr(getattr(request, "url", None), "path", "") or "")[:512] or None
            ip = client_ip(request)
            ua = request.headers.get("user-agent")
            user_agent = ua[:255] if ua else None
        if state is not None and getattr(state, "auth_kind", None) == "api_token" and actor_type == "user":
            actor_type = "api_token"
        user_id = None
        uname = username
        if user is not None:
            user_id = getattr(user, "id", user if isinstance(user, int) else None)
            if uname is None:
                uname = getattr(user, "username", None)
        elif state is not None:
            user_id = getattr(state, "user_id", None)
            if uname is None:
                uname = getattr(state, "username", None)
        record = AuditLog(
            request_id=request_id,
            user_id=int(user_id) if user_id is not None else None,
            username=str(uname)[:64] if uname else None,
            actor_type=actor_type or "user",
            action=str(action)[:96],
            resource_type=str(resource_type)[:64] if resource_type else None,
            resource_id=str(resource_id)[:64] if resource_id is not None else None,
            method=method,
            path=path,
            status_code=status_code,
            ip=ip,
            user_agent=user_agent,
            outcome=outcome or "success",
            detail=mask_sensitive(detail) if detail is not None else None,
            created_at=utcnow(),
        )
        try:
            with db.begin_nested():
                db.add(record)
                db.flush()
        except Exception:
            logger.exception("failed to write audit log action=%s", action)
    except Exception:  # pragma: no cover - never break the caller
        logger.exception("failed to prepare audit log action=%s", action)
