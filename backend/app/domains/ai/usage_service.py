"""AI usage aggregation (AiUsage)."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core import ForbiddenError, ValidationAppError, to_iso
from app.models.ai import AiUsage
from app.models.auth import User

GROUP_BYS = ("day", "provider", "model", "user")


def _naive(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _bad(field: str, message: str):
    raise ValidationAppError(message, details=[{"field": field, "message": message}])


def _new_acc() -> dict[str, Any]:
    return {
        "requests": 0,
        "success": 0,
        "failed": 0,
        "fallback": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
        "latency_sum": 0.0,
        "latency_count": 0,
    }


def _acc_add(acc: dict[str, Any], row: AiUsage) -> None:
    acc["requests"] += 1
    if row.success:
        acc["success"] += 1
    else:
        acc["failed"] += 1
    if row.fallback:
        acc["fallback"] += 1
    acc["prompt_tokens"] += int(row.prompt_tokens or 0)
    acc["completion_tokens"] += int(row.completion_tokens or 0)
    acc["total_tokens"] += int(row.total_tokens or (int(row.prompt_tokens or 0) + int(row.completion_tokens or 0)))
    if row.latency_ms is not None:
        acc["latency_sum"] += float(row.latency_ms)
        acc["latency_count"] += 1


def _finalize(acc: dict[str, Any], *, with_latency: bool = True) -> dict[str, Any]:
    avg = round(acc["latency_sum"] / acc["latency_count"], 1) if acc["latency_count"] else 0.0
    data: dict[str, Any] = {
        "requests": acc["requests"],
        "success": acc["success"],
        "failed": acc["failed"],
        "fallback": acc["fallback"],
        "prompt_tokens": acc["prompt_tokens"],
        "completion_tokens": acc["completion_tokens"],
        "total_tokens": acc["total_tokens"],
    }
    if with_latency:
        data["avg_latency_ms"] = avg
    return data


def get_usage(
    db: Session,
    *,
    user: Any,
    start: datetime,
    end: datetime,
    group_by: str = "day",
    user_id: int | None = None,
    provider: str | None = None,
) -> dict[str, Any]:
    if not isinstance(group_by, str) or group_by not in GROUP_BYS:
        _bad("group_by", "group_by 必须为 " + ", ".join(GROUP_BYS) + " 之一")
    role = getattr(user, "role", None)
    is_admin = role == "admin"
    current_uid = getattr(user, "id", None)
    if user_id is not None:
        try:
            uid_val = int(user_id)
        except (TypeError, ValueError):
            _bad("user_id", "user_id 必须为整数")
        if not is_admin and uid_val != current_uid:
            raise ForbiddenError("只能查看自己的 AI 用量", details={"reason": "forbidden", "field": "user_id"})
        filter_uid: int | None = uid_val
    else:
        filter_uid = None if is_admin else current_uid

    s_n, e_n = _naive(start), _naive(end)
    conditions = [AiUsage.created_at >= s_n, AiUsage.created_at <= e_n]
    if filter_uid is not None:
        conditions.append(AiUsage.user_id == filter_uid)
    if provider:
        conditions.append(AiUsage.provider == provider)
    rows = list(db.execute(select(AiUsage).where(*conditions)).scalars().all())

    totals_acc = _new_acc()
    buckets: dict[str, dict[str, Any]] = {}
    for row in rows:
        _acc_add(totals_acc, row)
        if group_by == "day":
            key = row.created_at.strftime("%Y-%m-%d") if row.created_at is not None else "unknown"
        elif group_by == "provider":
            key = (row.provider or "fallback")
        elif group_by == "model":
            key = (row.model or "unknown")
        else:
            key = str(row.user_id) if row.user_id is not None else "none"
        acc = buckets.setdefault(key, _new_acc())
        _acc_add(acc, row)

    labels: dict[str, str] = {}
    if group_by == "user":
        ids = []
        for k in buckets.keys():
            if k.isdigit():
                ids.append(int(k))
        if ids:
            users = db.execute(select(User).where(User.id.in_(ids))).scalars().all()
            for u in users:
                labels[str(u.id)] = u.display_name or u.username or ("用户 " + str(u.id))

    items: list[dict[str, Any]] = []
    for key, acc in buckets.items():
        item: dict[str, Any] = {"key": key, "key_type": group_by}
        if group_by == "user":
            item["label"] = labels.get(key, "系统/未知" if key == "none" else ("用户 " + key))
        item.update(_finalize(acc))
        items.append(item)

    if group_by == "day":
        items.sort(key=lambda it: it["key"])
    else:
        items.sort(key=lambda it: (-it["requests"], -it["total_tokens"], it["key"]))

    return {
        "group_by": group_by,
        "start": to_iso(start),
        "end": to_iso(end),
        "totals": _finalize(totals_acc),
        "items": items,
    }
