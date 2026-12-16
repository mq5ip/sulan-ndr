"""Policy condition validation and evaluation (shared shape with correlation rules)."""
from __future__ import annotations

from typing import Any

from app.core.errors import ValidationAppError
from app.core.time import utcnow

# Alert fields a response policy may reference.
POLICY_FIELDS: tuple[str, ...] = (
    "severity", "alert_type", "source", "engine", "src_ip", "dst_ip", "dst_port",
    "protocol", "kill_chain_phase", "mitre_tactic", "confidence", "ioc_id", "asset_id",
)

OPS: tuple[str, ...] = (
    "eq", "ne", "in", "not_in", "contains", "startswith", "endswith", "gte", "lte", "exists",
)

SEVERITY_RANK: dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def validate_conditions(conditions: Any, fields: tuple[str, ...] = POLICY_FIELDS) -> dict[str, Any]:
    """Validate a {operator, items:[{field, op, value}]} object; raises 422."""
    if conditions is None:
        return {"operator": "and", "items": []}
    if not isinstance(conditions, dict):
        raise ValidationAppError(
            "conditions 必须为对象",
            details=[{"field": "conditions", "message": "格式应为 {operator, items}"}],
        )
    operator = conditions.get("operator", "and")
    if operator not in ("and", "or"):
        raise ValidationAppError(
            "conditions.operator 非法",
            details=[{"field": "conditions.operator", "message": "必须为 and 或 or"}],
        )
    items = conditions.get("items", [])
    if not isinstance(items, list):
        raise ValidationAppError(
            "conditions.items 必须为数组",
            details=[{"field": "conditions.items", "message": "必须为数组"}],
        )
    if len(items) > 50:
        raise ValidationAppError(
            "conditions.items 过多",
            details=[{"field": "conditions.items", "message": "最多 50 条"}],
        )
    clean: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        prefix = f"conditions.items[{idx}]"
        if not isinstance(item, dict):
            raise ValidationAppError(
                "条件项格式非法", details=[{"field": prefix, "message": "必须为对象"}]
            )
        field = item.get("field")
        op = item.get("op")
        value = item.get("value")
        if field not in fields:
            raise ValidationAppError(
                f"未知条件字段: {field}",
                details=[{"field": prefix + ".field", "message": f"必须为 {', '.join(fields)} 之一"}],
            )
        if op not in OPS:
            raise ValidationAppError(
                f"未知条件操作符: {op}",
                details=[{"field": prefix + ".op", "message": f"必须为 {', '.join(OPS)} 之一"}],
            )
        if op in ("in", "not_in"):
            if not isinstance(value, list):
                raise ValidationAppError(
                    f"{op} 的 value 必须为数组",
                    details=[{"field": prefix + ".value", "message": "必须为数组"}],
                )
        if op == "exists" and not isinstance(value, bool):
            raise ValidationAppError(
                "exists 的 value 必须为布尔值",
                details=[{"field": prefix + ".value", "message": "必须为 true/false"}],
            )
        if op in ("gte", "lte"):
            if isinstance(value, bool) or not isinstance(value, (int, float, str)):
                raise ValidationAppError(
                    f"{op} 的 value 必须为数字或严重级别/字符串",
                    details=[{"field": prefix + ".value", "message": "必须为数字、严重级别或字符串"}],
                )
            if value is None:
                raise ValidationAppError(
                    f"{op} 的 value 不能为空",
                    details=[{"field": prefix + ".value", "message": "不能为空"}],
                )
        clean.append({"field": field, "op": op, "value": value})
    return {"operator": operator, "items": clean}


def _is_empty(value: Any) -> bool:
    return value is None or value == "" or (isinstance(value, (list, dict, tuple)) and len(value) == 0)


def _as_number(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        v = value.strip()
        if v in SEVERITY_RANK:
            return float(SEVERITY_RANK[v])
        if v == "urgent":
            return 4.0
        try:
            return float(v)
        except ValueError:
            return None
    return None


def _compare_gte(actual: Any, expected: Any) -> bool:
    if isinstance(expected, str) and expected.lower() in SEVERITY_RANK and isinstance(actual, str) and actual.lower() in SEVERITY_RANK:
        return SEVERITY_RANK[actual.lower()] >= SEVERITY_RANK[expected.lower()]
    a, e = _as_number(actual), _as_number(expected)
    if a is not None and e is not None:
        return a >= e
    if actual is None:
        return False
    return str(actual) >= str(expected)


def _compare_lte(actual: Any, expected: Any) -> bool:
    if isinstance(expected, str) and expected.lower() in SEVERITY_RANK and isinstance(actual, str) and actual.lower() in SEVERITY_RANK:
        return SEVERITY_RANK[actual.lower()] <= SEVERITY_RANK[expected.lower()]
    a, e = _as_number(actual), _as_number(expected)
    if a is not None and e is not None:
        return a <= e
    if actual is None:
        return False
    return str(actual) <= str(expected)


def _eq(actual: Any, expected: Any) -> bool:
    if actual is None:
        return expected is None
    if isinstance(actual, bool) or isinstance(expected, bool):
        if isinstance(expected, str) and expected.lower() in ("true", "false"):
            return bool(actual) == (expected.lower() == "true")
        if isinstance(actual, str) and actual.lower() in ("true", "false"):
            return (actual.lower() == "true") == bool(expected)
        return actual == expected
    if isinstance(actual, str) and isinstance(expected, str):
        return actual.lower() == expected.lower()
    try:
        return actual == expected or str(actual) == str(expected)
    except Exception:  # pragma: no cover
        return False


def eval_items(items: list[dict[str, Any]], record: dict[str, Any]) -> bool:
    """Evaluate a list of condition items (all must pass — AND semantics)."""
    for item in items or []:
        field = item.get("field")
        op = item.get("op")
        expected = item.get("value")
        actual = record.get(field) if isinstance(record, dict) else None
        if op == "exists":
            present = not _is_empty(actual)
            if present != bool(expected):
                return False
            continue
        if actual is None and op != "ne" and op != "not_in":
            return False
        if op == "eq":
            ok = _eq(actual, expected)
        elif op == "ne":
            ok = not _eq(actual, expected)
        elif op == "in":
            ok = any(_eq(actual, v) for v in expected) if isinstance(expected, list) else False
        elif op == "not_in":
            ok = (not any(_eq(actual, v) for v in expected)) if isinstance(expected, list) else True
        elif op == "contains":
            if isinstance(actual, (list, tuple, set)):
                ok = any(_eq(a, expected) or (isinstance(a, str) and isinstance(expected, str) and expected.lower() in a.lower()) for a in actual)
            else:
                ok = str(expected).lower() in str(actual).lower() if actual is not None else False
        elif op == "startswith":
            ok = str(actual).lower().startswith(str(expected).lower()) if actual is not None else False
        elif op == "endswith":
            ok = str(actual).lower().endswith(str(expected).lower()) if actual is not None else False
        elif op == "gte":
            ok = _compare_gte(actual, expected)
        elif op == "lte":
            ok = _compare_lte(actual, expected)
        else:  # pragma: no cover - validated earlier
            ok = False
        if not ok:
            return False
    return True


def eval_conditions(conditions: Any, record: dict[str, Any]) -> bool:
    """Evaluate {operator, items} against a record. Empty conditions match all."""
    if not isinstance(conditions, dict):
        return True
    items = conditions.get("items") or []
    if not isinstance(items, list) or not items:
        return True
    operator = (conditions.get("operator") or "and").lower()
    if operator == "or":
        return any(eval_items([item], record) for item in items)
    return eval_items(items, record)
