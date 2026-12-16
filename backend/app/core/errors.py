"""Unified error model and exception handlers (docs/API.md 1.4)."""
from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("ndr.errors")

RID_ALLOWED = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.:-")


class AppError(Exception):
    """Application error rendered as {error:{code,message,details,request_id}}."""

    def __init__(
        self,
        status_code: int = 400,
        code: str = "BAD_REQUEST",
        message: str = "请求错误",
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers or {}


class BadRequestError(AppError):
    def __init__(self, message: str = "请求错误", details: Any = None, code: str = "BAD_REQUEST"):
        super().__init__(400, code, message, details)


class NotFoundError(AppError):
    def __init__(self, message: str = "资源不存在", details: Any = None, code: str = "NOT_FOUND"):
        super().__init__(404, code, message, details)


class ConflictError(AppError):
    def __init__(self, message: str = "资源冲突", details: Any = None, code: str = "CONFLICT"):
        super().__init__(409, code, message, details)


class ValidationAppError(AppError):
    def __init__(self, message: str = "参数校验失败", details: Any = None):
        super().__init__(422, "VALIDATION_ERROR", message, details)


class UnauthorizedError(AppError):
    def __init__(self, message: str = "未认证或凭证已失效", details: Any = None, code: str = "UNAUTHENTICATED"):
        super().__init__(401, code, message, details, headers={"WWW-Authenticate": "Bearer"})


class ForbiddenError(AppError):
    def __init__(self, message: str = "权限不足", details: Any = None, code: str = "FORBIDDEN"):
        super().__init__(403, code, message, details)


class RateLimitedError(AppError):
    def __init__(self, message: str = "请求过于频繁", retry_after: int = 60, details: Any = None):
        super().__init__(
            429,
            "RATE_LIMITED",
            message,
            details or {"retry_after": retry_after},
            headers={"Retry-After": str(retry_after)},
        )


def new_request_id() -> str:
    return "req_" + uuid.uuid4().hex[:24]


def get_request_id(request: Request | None) -> str:
    if request is not None:
        rid = getattr(request.state, "request_id", None)
        if rid:
            return rid
        header = request.headers.get("x-request-id")
        if header:
            return header
    return new_request_id()


def error_payload(
    code: str, message: str, details: Any = None, request_id: str | None = None
) -> dict[str, Any]:
    return {
        "error": {
            "code": code,
            "message": message,
            "details": details if details is not None else [],
            "request_id": request_id or new_request_id(),
        }
    }


def error_response(
    status_code: int,
    code: str,
    message: str,
    request: Request | None = None,
    details: Any = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    rid = get_request_id(request)
    hdrs = {"X-Request-ID": rid}
    if headers:
        hdrs.update(headers)
    return JSONResponse(
        status_code=status_code,
        content=error_payload(code, message, details, rid),
        headers=hdrs,
    )


_STATUS_CODE_MAP = {
    400: "BAD_REQUEST",
    401: "UNAUTHENTICATED",
    403: "FORBIDDEN",
    404: "NOT_FOUND",
    405: "METHOD_NOT_ALLOWED",
    409: "CONFLICT",
    413: "PAYLOAD_TOO_LARGE",
    415: "UNSUPPORTED_MEDIA_TYPE",
    422: "VALIDATION_ERROR",
    428: "CONFIRMATION_REQUIRED",
    429: "RATE_LIMITED",
    500: "INTERNAL_ERROR",
    503: "SERVICE_UNAVAILABLE",
}


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error_handler(request: Request, exc: AppError) -> JSONResponse:
        return error_response(
            exc.status_code, exc.code, exc.message, request, exc.details, exc.headers
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for err in exc.errors():
            loc = [str(p) for p in err.get("loc", []) if p not in ("body", "query", "path", "header", "cookie")]
            field = ".".join(loc) if loc else ".".join(str(p) for p in err.get("loc", []))
            msg = err.get("msg", "invalid")
            details.append({"field": field or "body", "message": msg, "type": err.get("type")})
        return error_response(422, "VALIDATION_ERROR", "参数校验失败", request, details)

    @app.exception_handler(StarletteHTTPException)
    async def _http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _STATUS_CODE_MAP.get(exc.status_code, "HTTP_ERROR")
        detail = exc.detail if isinstance(exc.detail, str) else None
        if exc.status_code == 404 and (not detail or detail == "Not Found"):
            message = "资源不存在"
        elif not detail:
            message = "请求失败"
        else:
            message = detail
        headers = dict(getattr(exc, "headers", None) or {})
        return error_response(exc.status_code, code, message, request, headers=headers)

    @app.exception_handler(Exception)
    async def _unhandled_handler(request: Request, exc: Exception) -> JSONResponse:
        rid = get_request_id(request)
        logger.exception(
            "unhandled error request_id=%s path=%s", rid, getattr(request, "url", None)
        )
        return error_response(500, "INTERNAL_ERROR", "服务器内部错误", request)
