"""Single-use confirmation tokens for dangerous host / network operations.

See docs/API.md section 17.7. Tokens are bound to action + target + issuer,
expire after `security.confirm_token_ttl_seconds` (default 120s) and can be
consumed exactly once (conditional UPDATE ... WHERE used_at IS NULL).
"""
from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.models.system import ConfirmationToken

from .audit import write_audit
from .errors import AppError, ValidationAppError
from .security import generate_confirm_token, hash_confirm_token
from .settings_service import get_setting
from .time import ensure_utc, to_iso, utcnow

logger = logging.getLogger("ndr.confirm")

CONFIRM_ACTIONS: tuple[str, ...] = (
    "service.restart",
    "host.reboot",
    "network.apply",
    "host.isolate",
    "host.restore",
    "dns.apply",
    "system.offline_upgrade",
    "system.online_upgrade",
    "storage.purge",
)

CONFIRM_HEADER = "X-Confirm-Token"
DEFAULT_TTL_SECONDS = 120


def _confirm_error(reason: str, message: str, status_code: int = 428) -> AppError:
    return AppError(
        status_code,
        "CONFIRMATION_REQUIRED",
        message,
        details={"reason": reason},
    )


def _audit_confirm(
    request: Any,
    user: Any,
    outcome: str,
    action: str,
    target: str | None,
    extra: dict[str, Any] | None = None,
) -> None:
    """Persist a confirmation audit record in its own session so it survives
    even when the calling request subsequently fails."""
    detail: dict[str, Any] = {"confirm_action": action, "target": target}
    if extra:
        detail.update(extra)
    try:
        from .db import session_scope

        with session_scope() as adb:
            write_audit(
                adb,
                request=request,
                user=user,
                action="confirm.use",
                resource_type="confirmation_token",
                outcome=outcome,
                detail=detail,
                status_code=428 if outcome in ("denied", "failure") else None,
            )
    except Exception:  # pragma: no cover - audit must not break the flow
        logger.exception("failed to audit confirmation token usage")


def issue_confirm_token(
    db: Session,
    user: Any,
    action: str,
    target: str,
    purpose: str = "host_action",
    ttl_seconds: int | None = None,
) -> tuple[str, ConfirmationToken]:
    """Create a confirmation token. Returns (plain_token, row); only hash stored."""
    if action not in CONFIRM_ACTIONS:
        raise ValidationAppError(
            "不支持的确认动作",
            details=[{"field": "action", "message": f"必须为 {', '.join(CONFIRM_ACTIONS)} 之一"}],
        )
    if not isinstance(target, str) or not target.strip() or len(target) > 200:
        raise ValidationAppError(
            "target 非法", details=[{"field": "target", "message": "必须为非空字符串且不超过 200 字符"}]
        )
    target = target.strip()
    if not isinstance(purpose, str) or not purpose.strip():
        purpose = "host_action"
    purpose = purpose.strip()[:200]
    if ttl_seconds is None:
        try:
            ttl_seconds = int(get_setting(db, "security.confirm_token_ttl_seconds", DEFAULT_TTL_SECONDS))
        except Exception:
            ttl_seconds = DEFAULT_TTL_SECONDS
    ttl_seconds = max(1, int(ttl_seconds))
    now = utcnow()
    plain = generate_confirm_token()
    row = ConfirmationToken(
        token_hash=hash_confirm_token(plain),
        action=action,
        target=target,
        purpose=purpose,
        issued_to=getattr(user, "id", None),
        expires_at=now + timedelta(seconds=ttl_seconds),
        created_at=now,
    )
    db.add(row)
    db.flush()
    return plain, row


def _extract_token(request_or_token: Any) -> tuple[str | None, Any]:
    """Return (token, request). Accepts a Request, a header string or None."""
    if request_or_token is None:
        return None, None
    if isinstance(request_or_token, str):
        return (request_or_token.strip() or None), None
    request = request_or_token
    token = None
    try:
        headers = request.headers
        token = headers.get("x-confirm-token")
        if not token:
            state = getattr(request, "state", None)
            token = getattr(state, "confirm_token", None) if state is not None else None
    except Exception:  # pragma: no cover
        token = None
    token = str(token).strip() if token else None
    return (token or None), request


def require_confirm_token(
    db: Session,
    request_or_token: Any,
    action: str,
    target: str,
    user: Any = None,
) -> ConfirmationToken:
    """Validate and consume a confirmation token, or raise 428/422.

    Missing / malformed / unknown / used / expired -> 428 CONFIRMATION_REQUIRED
    with details.reason in missing|invalid|used|expired.
    action/target/issuer mismatch -> 422 CONFIRMATION_REQUIRED reason="mismatch".
    """
    token, request = _extract_token(request_or_token)
    if not token:
        _audit_confirm(request, user, "denied", action, target, {"reason": "missing"})
        raise _confirm_error("missing", "缺少确认令牌（X-Confirm-Token）")
    if len(token) < 16 or len(token) > 256 or any(ch.isspace() for ch in token):
        _audit_confirm(request, user, "denied", action, target, {"reason": "invalid"})
        raise _confirm_error("invalid", "确认令牌格式无效")
    now = utcnow()
    row = db.scalar(
        select(ConfirmationToken).where(ConfirmationToken.token_hash == hash_confirm_token(token))
    )
    if row is None:
        _audit_confirm(request, user, "denied", action, target, {"reason": "invalid"})
        raise _confirm_error("invalid", "确认令牌无效")
    if row.used_at is not None:
        _audit_confirm(request, user, "denied", action, target, {"reason": "used"})
        raise _confirm_error("used", "确认令牌已使用")
    expires = ensure_utc(row.expires_at)
    if expires is not None and expires <= now:
        _audit_confirm(request, user, "denied", action, target, {"reason": "expired"})
        raise _confirm_error("expired", "确认令牌已过期，请重新获取")
    uid = getattr(user, "id", None)
    if (row.action != action) or ((row.target or "") != (target or "")) or (
        row.issued_to is not None and uid is not None and row.issued_to != uid
    ):
        _audit_confirm(request, user, "denied", action, target, {"reason": "mismatch"})
        raise _confirm_error("mismatch", "确认令牌与当前操作不匹配", status_code=422)
    result = db.execute(
        update(ConfirmationToken)
        .where(ConfirmationToken.id == row.id, ConfirmationToken.used_at.is_(None))
        .values(used_at=now)
    )
    if result.rowcount == 0:
        _audit_confirm(request, user, "denied", action, target, {"reason": "used"})
        raise _confirm_error("used", "确认令牌已使用")
    row.used_at = now
    try:
        # Commit the single-use consumption before writing the independent audit
        # session: the caller holds its row locks until commit, so a
        # separate-session insert could block behind the same transaction.
        # Callers always consume the token before performing business writes.
        db.commit()
    except Exception:  # pragma: no cover
        db.rollback()
        raise
    _audit_confirm(request, user, "success", action, target, {"token_id": row.id, "expires_at": to_iso(expires)})
    return row
