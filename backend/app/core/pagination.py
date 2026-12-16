"""Pagination helpers implementing the unified list envelope."""
from __future__ import annotations

import math
from typing import Any, Callable, Iterable

from fastapi import Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from sqlalchemy.sql import Select

from .errors import ValidationAppError

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 20


class PageParams:
    """FastAPI dependency: `params: PageParams = Depends()`."""

    def __init__(
        self,
        page: int = Query(1, ge=1),
        page_size: int = Query(DEFAULT_PAGE_SIZE, ge=1, le=MAX_PAGE_SIZE),
    ) -> None:
        self.page = int(page)
        self.page_size = int(page_size)

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        return self.page_size

    @classmethod
    def from_request(cls, request: Request) -> "PageParams":
        """Build from raw query params (for helpers that are not FastAPI dependencies)."""
        raw_page = request.query_params.get("page", "1")
        raw_size = request.query_params.get("page_size", str(DEFAULT_PAGE_SIZE))
        try:
            page = int(raw_page)
            page_size = int(raw_size)
        except (TypeError, ValueError):
            raise ValidationAppError(
                "分页参数非法",
                details=[{"field": "page", "message": "page 与 page_size 必须为整数"}],
            ) from None
        if page < 1:
            raise ValidationAppError(
                "分页参数非法", details=[{"field": "page", "message": "page 必须 >= 1"}]
            )
        if page_size < 1 or page_size > MAX_PAGE_SIZE:
            raise ValidationAppError(
                "分页参数非法",
                details=[
                    {"field": "page_size", "message": f"page_size 必须为 1-{MAX_PAGE_SIZE}"}
                ],
            )
        return cls(page=page, page_size=page_size)

    def __repr__(self) -> str:  # pragma: no cover
        return f"PageParams(page={self.page}, page_size={self.page_size})"


def page_response(items: Iterable[Any], total: int, page: int, page_size: int) -> dict[str, Any]:
    total = int(total or 0)
    page = max(1, int(page))
    page_size = max(1, int(page_size))
    pages = math.ceil(total / page_size) if total > 0 else 0
    return {
        "items": list(items),
        "total": total,
        "page": page,
        "page_size": page_size,
        "pages": pages,
    }


def _serialize(rows: Iterable[Any], schema: Callable[[Any], Any] | None) -> list[Any]:
    """Convert ORM rows into JSON-ready items.

    A pydantic model class is validated and dumped in JSON mode (so datetimes
    become ISO-8601 strings and the result can be returned from a route as-is);
    a plain callable is applied per row.
    """
    if schema is None:
        return list(rows)
    if hasattr(schema, "model_validate"):
        out: list[Any] = []
        for row in rows:
            obj = schema.model_validate(row)
            out.append(obj.model_dump(mode="json") if hasattr(obj, "model_dump") else obj)
        return out
    return [schema(r) for r in rows]


def paginate(
    a: Any,
    b: Any,
    c: Any = None,
    schema: Callable[[Any], Any] | None = None,
    *,
    db: Session | None = None,
) -> dict[str, Any]:
    """Paginate a SQLAlchemy 2 select() statement.

    Two calling styles are supported:
      - paginate(db, stmt, params, schema=None)
      - paginate(stmt, params, schema=None, db=db)
    Returns {items, total, page, page_size, pages}.
    """
    if db is None and not hasattr(a, "where"):
        # paginate(db, stmt, params, schema)
        db, stmt, params = a, b, c
        if params is None:
            raise TypeError("paginate(db, stmt, params) requires PageParams")
    else:
        stmt, params = a, b
        if c is not None and schema is None:
            schema = c
    if db is None:
        raise TypeError("paginate() requires a Session (pass db=...)")
    if not isinstance(stmt, Select):
        # Legacy Query objects are rejected to keep SQLAlchemy 2 style explicit.
        raise TypeError("paginate() expects a SQLAlchemy 2 select() statement")
    count_stmt = select(func.count()).select_from(stmt.order_by(None).subquery())
    total = int(db.scalar(count_stmt) or 0)
    rows = db.scalars(stmt.offset(params.offset).limit(params.limit)).all()
    items = _serialize(rows, schema)
    return page_response(items, total, params.page, params.page_size)


def paginate_rows(rows: Iterable[Any], total: int, params: PageParams) -> dict[str, Any]:
    return page_response(rows, total, params.page, params.page_size)
