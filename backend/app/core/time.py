"""UTC time helpers shared by every domain.

The API contract (docs/API.md 1.3) requires ISO-8601 UTC timestamps ending in
`Z`. PostgreSQL returns timezone-aware datetimes; any legacy naive value read
from the database is still treated as UTC.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any

from .errors import AppError, ValidationAppError

_WINDOW_RE = re.compile(r"^(\d+)\s*([smhd])$")
_UNIT_HOURS = {"s": 1 / 3600, "m": 1 / 60, "h": 1.0, "d": 24.0}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def to_iso(dt: datetime | None) -> str | None:
    """Format as `YYYY-MM-DDTHH:MM:SS[.mmm]Z`."""
    if dt is None:
        return None
    dt = ensure_utc(dt)
    base = dt.strftime("%Y-%m-%dT%H:%M:%S")
    if dt.microsecond:
        return f"{base}.{dt.microsecond // 1000:03d}Z"
    return base + "Z"


def parse_datetime(value: Any, field: str = "time") -> datetime:
    """Parse an ISO-8601 timestamp that MUST carry a timezone.

    Naive strings, date-only strings and non-strings raise 422 VALIDATION_ERROR.
    """
    if isinstance(value, datetime):
        if value.tzinfo is None:
            raise ValidationAppError(
                f"{field} 必须包含时区信息",
                details=[{"field": field, "message": "必须包含时区（Z 或 ±hh:mm）"}],
            )
        return value.astimezone(timezone.utc)
    if not isinstance(value, str):
        raise ValidationAppError(
            f"{field} 必须是 ISO-8601 时间字符串",
            details=[{"field": field, "message": "必须为 ISO-8601 字符串"}],
        )
    raw = value.strip()
    if len(raw) <= 10 or ("T" not in raw and " " not in raw):
        raise ValidationAppError(
            f"{field} 必须为带时区的日期时间",
            details=[{"field": field, "message": "仅日期或缺少时间的值不被接受"}],
        )
    iso = raw
    if iso.endswith("Z") or iso.endswith("z"):
        iso = iso[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        raise ValidationAppError(
            f"{field} 时间格式非法",
            details=[{"field": field, "message": "必须为 ISO-8601 格式"}],
        ) from None
    if dt.tzinfo is None:
        raise ValidationAppError(
            f"{field} 必须包含时区信息",
            details=[{"field": field, "message": "必须包含时区（Z 或 ±hh:mm）"}],
        )
    return dt.astimezone(timezone.utc)


def window_to_range(
    window: str = "24h", now: datetime | None = None
) -> tuple[datetime, datetime]:
    """Convert a window like 1h / 6h / 24h / 7d / 30d into (start, end)."""
    if not isinstance(window, str):
        raise ValidationAppError(
            "window 参数非法", details=[{"field": "window", "message": "必须为字符串"}]
        )
    m = _WINDOW_RE.match(window.strip().lower())
    if not m:
        raise ValidationAppError(
            "window 参数非法",
            details=[
                {"field": "window", "message": "支持格式：<数字><s|m|h|d>，如 1h、24h、7d、30d"}
            ],
        )
    amount = int(m.group(1))
    unit = m.group(2)
    if amount <= 0:
        raise ValidationAppError(
            "window 参数非法", details=[{"field": "window", "message": "必须大于 0"}]
        )
    hours = amount * _UNIT_HOURS[unit]
    if hours > 24 * 90:
        raise ValidationAppError(
            "window 超出最大范围 90 天",
            details=[{"field": "window", "message": "最大 90d"}],
        )
    end = ensure_utc(now) or utcnow()
    start = end - timedelta(seconds=hours * 3600)
    return start, end


def parse_time_range(
    start: Any = None,
    end: Any = None,
    default_hours: int = 24,
    max_days: int = 90,
    now: datetime | None = None,
) -> tuple[datetime, datetime]:
    """Resolve optional start/end inputs to a validated UTC (start, end) range.

    - both None: (now - default_hours, now)
    - start only: end = now
    - end only: start = end - default_hours
    - start must be strictly earlier than end; span must not exceed max_days.
    """
    now_dt = ensure_utc(now) or utcnow()
    start_dt = parse_datetime(start, "start") if start not in (None, "") else None
    end_dt = parse_datetime(end, "end") if end not in (None, "") else None
    if end_dt is None:
        end_dt = now_dt
    if start_dt is None:
        start_dt = end_dt - timedelta(hours=default_hours)
    if start_dt >= end_dt:
        raise ValidationAppError(
            "start 必须早于 end",
            details=[{"field": "start", "message": "start 必须早于 end"}],
        )
    if max_days and (end_dt - start_dt) > timedelta(days=max_days):
        raise ValidationAppError(
            f"时间范围不得超过 {max_days} 天",
            details=[{"field": "end", "message": f"时间跨度不得超过 {max_days} 天"}],
        )
    return start_dt, end_dt


def apply_time_filters(stmt, column, start: Any = None, end: Any = None, max_days: int = 0):
    """Optional helper: apply start (inclusive) / end (exclusive) to a select()."""
    if start not in (None, ""):
        stmt = stmt.where(column >= parse_datetime(start, "start"))
    if end not in (None, ""):
        stmt = stmt.where(column < parse_datetime(end, "end"))
    return stmt
