"""Auth domain routes: /auth, /users, /api-tokens, /audit-logs."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.deps import get_current_user, require_admin, require_role
from app.core.errors import ForbiddenError
from app.core.pagination import PageParams
from app.core.schemas import BatchDeleteIn
from app.core.time import to_iso
from app.models.auth import User
from app.models.enums import Role

from . import service
from .schemas import (
    ApiTokenCreate,
    ApiTokenCreated,
    ApiTokenListOut,
    AuditLogListOut,
    CaptchaOut,
    ChangePasswordRequest,
    LoginTwoFactorRequest,
    LoginRequest,
    LogoutRequest,
    RecoveryRegenerateOut,
    RecoveryRegenerateRequest,
    RefreshRequest,
    TokenResponse,
    TwoFactorChallenge,
    TwoFactorDisableOut,
    TwoFactorDisableRequest,
    TwoFactorEnableOut,
    TwoFactorEnableRequest,
    TwoFactorResetOut,
    TwoFactorSetupOut,
    TwoFactorStatusOut,
    UserCreate,
    UserListOut,
    UserOut,
    UserUpdate,
)

# ---------------------------------------------------------------------------
# /auth
# ---------------------------------------------------------------------------
auth_router = APIRouter(prefix="/auth", tags=["auth"])


@auth_router.get("/captcha", response_model=CaptchaOut, summary="获取一次性图形验证码（SVG）")
def auth_captcha(response: Response, request: Request) -> dict[str, Any]:
    result = service.issue_captcha(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.post(
    "/login",
    response_model=TokenResponse | TwoFactorChallenge,
    summary="登录（连续失败后需图形验证码；启用 2FA 时返回二次验证挑战）",
)
def auth_login(
    body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> Any:
    result = service.login(db, body, request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.post("/login/2fa", response_model=TokenResponse, summary="完成 TOTP / 恢复码二次验证并签发令牌")
def auth_login_2fa(
    body: LoginTwoFactorRequest, request: Request, response: Response, db: Session = Depends(get_db)
) -> TokenResponse:
    result = service.login_two_factor(db, body, request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.get("/2fa/status", response_model=TwoFactorStatusOut, summary="当前用户二次验证状态")
def auth_2fa_status(
    user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> dict[str, Any]:
    return service.two_factor_status(db, user)


@auth_router.post("/2fa/setup", response_model=TwoFactorSetupOut, summary="开始设置 TOTP 二次验证（生成待确认密钥）")
def auth_2fa_setup(
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = service.setup_two_factor(db, user, request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.post("/2fa/enable", response_model=TwoFactorEnableOut, summary="校验 TOTP 并启用二次验证（返回一次性恢复码）")
def auth_2fa_enable(
    body: TwoFactorEnableRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = service.enable_two_factor(db, user, body, request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.post("/2fa/disable", response_model=TwoFactorDisableOut, summary="校验密码与验证码后关闭二次验证")
def auth_2fa_disable(
    body: TwoFactorDisableRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.disable_two_factor(db, user, body, request)


@auth_router.post(
    "/2fa/recovery-codes/regenerate",
    response_model=RecoveryRegenerateOut,
    summary="重新生成一次性恢复码（旧恢复码立即失效）",
)
def auth_2fa_regenerate_recovery_codes(
    body: RecoveryRegenerateRequest,
    request: Request,
    response: Response,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    result = service.regenerate_recovery_codes(db, user, body, request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    return result


@auth_router.post("/refresh", response_model=TokenResponse, summary="刷新令牌（轮换 refresh）")
def auth_refresh(body: RefreshRequest, request: Request, db: Session = Depends(get_db)) -> TokenResponse:
    return service.refresh(db, body.refresh_token, request)


@auth_router.post("/logout", status_code=204, summary="登出并吊销 refresh 令牌")
def auth_logout(
    request: Request,
    body: LogoutRequest | None = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> Response:
    service.logout(db, user, body.refresh_token if body else None, request)
    return Response(status_code=204)


@auth_router.get("/me", response_model=UserOut, summary="当前用户")
def auth_me(user: User = Depends(get_current_user)) -> User:
    return user


@auth_router.post("/ws-ticket", status_code=201, summary="签发一次性 WebSocket 票据（30 秒有效）")
def auth_ws_ticket(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    state = request.state
    plain, expires_at = service.create_ws_ticket(
        db,
        user=user,
        auth_kind=getattr(state, "auth_kind", "jwt"),
        role=getattr(state, "role", None) or user.role,
        scopes=list(getattr(state, "scopes", None) or ["*"]),
        api_token_id=getattr(state, "api_token_id", None),
        token_version=int(getattr(user, "token_version", 0) or 0),
        access_exp=getattr(state, "access_exp", None),
        request=request,
    )
    return {
        "ticket": plain,
        "token_type": "ws-ticket",
        "expires_at": to_iso(expires_at),
        "expires_in_seconds": service.WS_TICKET_TTL_SECONDS,
    }


@auth_router.post("/change-password", summary="修改当前用户密码")
def auth_change_password(
    body: ChangePasswordRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    return service.change_password(db, user, body, request)


# ---------------------------------------------------------------------------
# /users
# ---------------------------------------------------------------------------
users_router = APIRouter(prefix="/users", tags=["users"])


@users_router.get("", response_model=UserListOut, summary="用户列表")
def users_list(
    params: PageParams = Depends(),
    q: str | None = Query(default=None, max_length=64),
    role: str | None = Query(default=None),
    is_active: bool | None = Query(default=None),
    db: Session = Depends(get_db),
    _actor: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.list_users(db, params, q=q, role=role, is_active=is_active)


@users_router.post("", response_model=UserOut, status_code=201, summary="创建用户")
def users_create(
    body: UserCreate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> User:
    return service.create_user(db, body, actor, request)


@users_router.get("/{user_id}", response_model=UserOut, summary="用户详情")
def users_get(
    user_id: int,
    db: Session = Depends(get_db),
    _actor: User = Depends(require_admin),
) -> User:
    return service.get_user(db, user_id)


@users_router.patch("/{user_id}", response_model=UserOut, summary="更新用户")
def users_update(
    user_id: int,
    body: UserUpdate,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> User:
    target = service.get_user(db, user_id)
    return service.update_user(db, target, body, actor, request)


@users_router.post("/{user_id}/unlock", response_model=UserOut, summary="解锁用户")
def users_unlock(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> User:
    target = service.get_user(db, user_id)
    return service.unlock_user(db, target, actor, request)


@users_router.post("/{user_id}/2fa/reset", response_model=TwoFactorResetOut, summary="管理员重置用户二次验证")
def users_reset_2fa(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict[str, Any]:
    target = service.get_user(db, user_id)
    return service.reset_two_factor(db, target, actor, request)


@users_router.post("/batch-delete", summary="批量停用用户")
def users_batch_delete(
    payload: BatchDeleteIn,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.batch_delete_users(db, list(payload.ids), actor, request)


@users_router.delete("/{user_id}", status_code=204, summary="停用用户")
def users_delete(
    user_id: int,
    request: Request,
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> Response:
    target = service.get_user(db, user_id)
    service.delete_user(db, target, actor, request)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# /api-tokens
# ---------------------------------------------------------------------------
tokens_router = APIRouter(prefix="/api-tokens", tags=["api-tokens"])


def _actor_role(request: Request, user: User) -> str:
    return getattr(request.state, "role", None) or user.role


@tokens_router.get("", response_model=ApiTokenListOut, summary="API 令牌列表")
def tokens_list(
    request: Request,
    params: PageParams = Depends(),
    user_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return service.list_api_tokens(db, params, user, _actor_role(request, user), user_id=user_id)


@tokens_router.post("", response_model=ApiTokenCreated, status_code=201, summary="创建 API 令牌（明文仅返回一次）")
def tokens_create(
    body: ApiTokenCreate,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> dict[str, Any]:
    return service.create_api_token(db, user, _actor_role(request, user), body, request)


@tokens_router.delete("/{token_id}", status_code=204, summary="吊销 API 令牌")
def tokens_delete(
    token_id: int,
    request: Request,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
) -> Response:
    service.revoke_api_token(db, token_id, user, _actor_role(request, user), request)
    return Response(status_code=204)


# ---------------------------------------------------------------------------
# /audit-logs
# ---------------------------------------------------------------------------
audit_router = APIRouter(prefix="/audit-logs", tags=["audit"])


@audit_router.get("", response_model=AuditLogListOut, summary="审计日志列表")
def audit_list(
    params: PageParams = Depends(),
    user_id: int | None = Query(default=None),
    action: str | None = Query(default=None, max_length=96),
    resource_type: str | None = Query(default=None, max_length=64),
    resource_id: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, max_length=16),
    method: str | None = Query(default=None, max_length=8),
    start: str | None = Query(default=None),
    end: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    _actor: User = Depends(require_admin),
) -> dict[str, Any]:
    return service.list_audit_logs(
        db, params, user_id=user_id, action=action, resource_type=resource_type,
        resource_id=resource_id, outcome=outcome, method=method, start=start, end=end, q=q,
    )


@audit_router.get("/export", summary="导出审计日志（CSV/JSON 附件）")
def audit_export(
    request: Request,
    format: str = Query(default="csv"),
    user_id: int | None = Query(default=None),
    action: str | None = Query(default=None, max_length=96),
    resource_type: str | None = Query(default=None, max_length=64),
    resource_id: str | None = Query(default=None, max_length=64),
    outcome: str | None = Query(default=None, max_length=16),
    method: str | None = Query(default=None, max_length=8),
    start: str | None = Query(default=None),
    end: str | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    db: Session = Depends(get_db),
    actor: User = Depends(require_admin),
) -> Response:
    content, media_type, filename, row_count = service.export_audit_logs(
        db, format, actor, request, user_id=user_id, action=action, resource_type=resource_type,
        resource_id=resource_id, outcome=outcome, method=method, start=start, end=end, q=q,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            "X-Export-Rows": str(row_count),
        },
    )


# Exported to app/main.py via load_domain_routers()
routers = [auth_router, users_router, tokens_router, audit_router]
