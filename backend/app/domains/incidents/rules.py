"""Correlation rule validation, evaluation and builtin rule seeding."""
from __future__ import annotations

import json
from typing import Any

from sqlalchemy import String, and_, cast, func, or_, select
from sqlalchemy.orm import Session

from app.core.alerts import SEVERITY_RANK
from app.core.errors import ValidationAppError
from app.models.incident import CorrelationRule

ALLOWED_FIELDS = (
    "source", "engine", "alert_type", "severity", "status", "src_ip", "dst_ip",
    "src_port", "dst_port", "protocol", "app_protocol", "kill_chain_phase",
    "mitre_tactic", "mitre_technique", "rule_sid", "asset_id", "false_positive",
    "tags", "probe_id",
)


# r15: conservative SQL push-down for the correlation window scan.  The
# authoritative predicate is still rules.evaluate_conditions() on every row;
# this only removes rows that can provably never satisfy a leaf condition, so
# the matched set is identical while 1.8k unlinked alerts are not fetched and
# re-evaluated for every rule of every alert.  Any leaf shape not understood
# here is left unfiltered (OR with an unknown branch disables push-down).
_SQL_SCALAR_STR_FIELDS = frozenset(
    {
        "alert_type", "kill_chain_phase", "severity", "source", "engine",
        "status", "protocol", "app_protocol", "rule_sid", "src_ip", "dst_ip",
        "mitre_tactic", "mitre_technique", "asset_id", "probe_id",
    }
)


def _sql_leaf(item: dict[str, Any], model: Any) -> Any | None:
    field = item.get("field")
    op = item.get("op")
    value = item.get("value")
    if field not in _SQL_SCALAR_STR_FIELDS or not hasattr(model, str(field)):
        return None
    col = getattr(model, field)
    text = func.lower(func.trim(cast(col, String)))
    if op == "contains" and isinstance(value, str) and value.strip():
        hay = func.coalesce(text, "none")
        return hay.contains(value.strip().lower(), autoescape=True)
    if op == "in" and isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        norms = [v.strip().lower() for v in value]
        expr = text.in_(norms)
        if any(v is None for v in value):
            expr = or_(expr, col.is_(None))
        return expr
    if op == "eq" and isinstance(value, str):
        return text == value.strip().lower()
    if op == "ne" and isinstance(value, str):
        return or_(col.is_(None), text != value.strip().lower())
    if op == "startswith" and isinstance(value, str) and value.strip():
        return func.coalesce(text, "none").startswith(value.strip().lower(), autoescape=True)
    if op == "endswith" and isinstance(value, str) and value.strip():
        return func.coalesce(text, "none").endswith(value.strip().lower(), autoescape=True)
    return None


def sql_prefilter(conditions: Any, model: Any) -> Any | None:
    if not isinstance(conditions, dict):
        return None
    items = [i for i in (conditions.get("items") or []) if isinstance(i, dict)]
    if not items:
        return None
    operator = str(conditions.get("operator") or "and").lower()
    parts = []
    for item in items:
        expr = _sql_leaf(item, model)
        if expr is None:
            if operator == "or":
                return None
            continue
        parts.append(expr)
    if not parts:
        return None
    return or_(*parts) if operator == "or" else and_(*parts)
ALLOWED_OPS = (
    "eq", "ne", "in", "not_in", "contains", "startswith", "endswith",
    "gte", "lte", "exists",
)
ALLOWED_OPERATORS = ("and", "or")
_NUMERIC_FIELDS = ("src_port", "dst_port", "asset_id")


def _err(message: str, **details: Any) -> ValidationAppError:
    payload = {"field": "conditions", "message": message}
    payload.update(details)
    return ValidationAppError(message, payload)


def validate_conditions(conditions: Any) -> dict[str, Any]:
    """Validate and normalise a conditions document. Raises ValidationAppError(422)."""
    if conditions is None:
        return {"operator": "and", "items": []}
    if not isinstance(conditions, dict):
        raise _err("conditions 必须是对象")
    unknown_top = set(conditions.keys()) - {"operator", "items"}
    if unknown_top:
        raise _err("conditions 含未知字段", unknown=sorted(unknown_top))
    operator = conditions.get("operator", "and")
    if operator not in ALLOWED_OPERATORS:
        raise _err("operator 必须是 and 或 or", allowed=list(ALLOWED_OPERATORS))
    items = conditions.get("items", [])
    if not isinstance(items, list):
        raise _err("items 必须是数组")
    if len(items) > 50:
        raise _err("items 最多 50 条")
    normalised: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            raise _err("条件项必须是对象", index=index)
        unknown_keys = set(item.keys()) - {"field", "op", "value"}
        if unknown_keys:
            raise _err("条件项含未知键", index=index, unknown=sorted(unknown_keys))
        field = item.get("field")
        op = item.get("op")
        if field not in ALLOWED_FIELDS:
            raise _err("未知的条件字段", index=index, field=field, allowed=list(ALLOWED_FIELDS))
        if op not in ALLOWED_OPS:
            raise _err("未知的条件操作符", index=index, op=op, allowed=list(ALLOWED_OPS))
        value = item.get("value")
        if op in ("in", "not_in"):
            if not isinstance(value, list) or not value:
                raise _err("in/not_in 的 value 必须是非空数组", index=index)
        elif op == "exists":
            if not isinstance(value, bool):
                raise _err("exists 的 value 必须是布尔值", index=index)
        elif op == "contains":
            if not isinstance(value, (str, list)) or (isinstance(value, str) and not value):
                raise _err("contains 的 value 必须是非空字符串或数组", index=index)
        elif op in ("gte", "lte"):
            if value is None or isinstance(value, bool):
                raise _err("gte/lte 的 value 必须是数值", index=index)
            if field == "severity":
                if isinstance(value, str):
                    if value.lower() not in SEVERITY_RANK:
                        raise _err("severity 取值非法", index=index, value=value)
                elif not isinstance(value, (int, float)):
                    raise _err("gte/lte 的 value 必须是数值", index=index)
            else:
                try:
                    float(value)
                except (TypeError, ValueError):
                    raise _err("gte/lte 的 value 必须是数值", index=index)
        elif op in ("startswith", "endswith"):
            if not isinstance(value, str) or not value:
                raise _err(f"{op} 的 value 必须是非空字符串", index=index)
        else:  # eq / ne / contains string
            if isinstance(value, (list, dict)):
                raise _err(f"{op} 的 value 不能是数组或对象", index=index)
        normalised.append({"field": field, "op": op, "value": value})
    return {"operator": operator, "items": normalised}


def validate_group_by(group_by: Any) -> list[str]:
    if group_by is None:
        return []
    if not isinstance(group_by, list):
        raise ValidationAppError("group_by 必须是数组", {"field": "group_by"})
    out: list[str] = []
    for field in group_by:
        if field not in ALLOWED_FIELDS:
            raise ValidationAppError(
                "group_by 含未知字段",
                {"field": "group_by", "value": field, "allowed": list(ALLOWED_FIELDS)},
            )
        if field not in out:
            out.append(field)
    if len(out) > 10:
        raise ValidationAppError("group_by 最多 10 个字段", {"field": "group_by"})
    return out


def get_field(alert: Any, field: str) -> Any:
    return getattr(alert, field, None)


def _as_str(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _eq(actual: Any, expected: Any, field: str) -> bool:
    if field == "severity":
        a = SEVERITY_RANK.get(str(actual).lower(), -1) if actual is not None else -1
        e = SEVERITY_RANK.get(str(expected).lower(), -2) if expected is not None else -2
        return a == e
    if isinstance(actual, bool) or isinstance(expected, bool):
        def _b(v: Any) -> bool:
            if isinstance(v, bool):
                return v
            return str(v).strip().lower() in ("1", "true", "yes", "on")
        return _b(actual) == _b(expected)
    if actual is None or expected is None:
        return actual is None and expected is None
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return float(actual) == float(expected)
    if field in _NUMERIC_FIELDS:
        try:
            return float(actual) == float(expected)
        except (TypeError, ValueError):
            return str(actual).lower() == str(expected).lower()
    return str(actual).strip().lower() == str(expected).strip().lower()


def _numeric(value: Any, field: str) -> float | None:
    if field == "severity":
        if isinstance(value, str):
            rank = SEVERITY_RANK.get(value.strip().lower())
            return float(rank) if rank is not None else None
        try:
            return float(value)
        except (TypeError, ValueError):
            return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def match_op(field: str, op: str, actual: Any, value: Any) -> bool:
    if op == "exists":
        present = actual is not None and actual != "" and actual != [] and actual != {}
        return present is bool(value)
    if op == "eq":
        return _eq(actual, value, field)
    if op == "ne":
        return not _eq(actual, value, field)
    if op == "in":
        return any(_eq(actual, v, field) for v in (value or []))
    if op == "not_in":
        return not any(_eq(actual, v, field) for v in (value or []))
    if op == "contains":
        if actual is None:
            return False
        if isinstance(actual, (list, tuple, set)):
            actual_list = [_as_str(v).strip().lower() for v in actual]
            if isinstance(value, list):
                wanted = [_as_str(v).strip().lower() for v in value]
                return any(w in actual_list for w in wanted)
            return _as_str(value).strip().lower() in actual_list
        if isinstance(value, list):
            hay = _as_str(actual).lower()
            return any(_as_str(v).lower() in hay for v in value if _as_str(v))
        return _as_str(value).lower() in _as_str(actual).lower()
    if op in ("startswith", "endswith"):
        if actual is None:
            return False
        text = _as_str(actual).lower()
        needle = _as_str(value).lower()
        return text.startswith(needle) if op == "startswith" else text.endswith(needle)
    if op in ("gte", "lte"):
        a = _numeric(actual, field)
        b = _numeric(value, field)
        if a is None or b is None:
            return False
        return a >= b if op == "gte" else a <= b
    return False


def evaluate_conditions(conditions: Any, alert: Any) -> bool:
    if not isinstance(conditions, dict):
        return False
    items = conditions.get("items") or []
    if not items:
        return True
    operator = conditions.get("operator", "and")
    results = []
    for item in items:
        if not isinstance(item, dict):
            continue
        field = item.get("field")
        op = item.get("op")
        if field not in ALLOWED_FIELDS or op not in ALLOWED_OPS:
            results.append(False)
            continue
        results.append(match_op(field, op, get_field(alert, field), item.get("value")))
    if operator == "or":
        return any(results)
    return all(results)


# r22: compile the immutable per-rule plan once for a window scan.  This is a
# pure evaluation detail of evaluate_conditions(); incidents.service keeps
# calling the public function whenever a caller/test replaces it.
def compile_conditions(conditions: Any):
    if not isinstance(conditions, dict):
        return lambda _alert: False
    items = conditions.get("items") or []
    if not items:
        return lambda _alert: True
    operator = conditions.get("operator", "and")
    checks = []
    for item in items:
        if not isinstance(item, dict):
            continue
        field, op, value = item.get("field"), item.get("op"), item.get("value")
        if field not in ALLOWED_FIELDS or op not in ALLOWED_OPS:
            checks.append(lambda _alert: False)
            continue
        if op == "contains" and isinstance(value, str):
            needle = value.lower()
            def check(alert, field=field, op=op, value=value, needle=needle):
                actual = getattr(alert, field, None)
                if actual is None:
                    return False
                if isinstance(actual, (list, tuple, set)):
                    return match_op(field, op, actual, value)
                return needle in _as_str(actual).lower()
            checks.append(check)
            continue
        checks.append(lambda alert, field=field, op=op, value=value: match_op(field, op, getattr(alert, field, None), value))
    compiled = tuple(checks)
    if operator == "or":
        return lambda alert: any(check(alert) for check in compiled)
    return lambda alert: all(check(alert) for check in compiled)


def compile_group_key(group_by: Any):
    """Return a row-key function with the exact compute_group_key() format."""
    fields = tuple(group_by or [])
    if not fields:
        return lambda _alert: "all"
    plan = tuple((field, field in ALLOWED_FIELDS, field in _NUMERIC_FIELDS) for field in fields)
    def key(alert):
        values = []
        for field, allowed, numeric in plan:
            value = getattr(alert, field, None) if allowed else None
            if isinstance(value, bool):
                values.append(bool(value))
            elif isinstance(value, (list, tuple, set)):
                values.append(sorted(_as_str(v).strip().lower() for v in value))
            elif value is None:
                values.append(None)
            else:
                values.append(_num_or_str(value) if numeric else _as_str(value).strip().lower())
        return json.dumps(values, ensure_ascii=False, sort_keys=True)
    return key


# Identity marker used only to detect a monkeypatched evaluator.
_DEFAULT_EVALUATE_CONDITIONS = evaluate_conditions


def compute_group_key(rule: Any, alert: Any) -> str:
    fields = list(rule.group_by or [])
    if not fields:
        return "all"
    values = []
    for field in fields:
        value = get_field(alert, field) if field in ALLOWED_FIELDS else None
        if isinstance(value, bool):
            values.append(bool(value))
        elif isinstance(value, (list, tuple, set)):
            values.append(sorted(_as_str(v).strip().lower() for v in value))
        elif value is None:
            values.append(None)
        else:
            values.append(_as_str(value).strip().lower() if field not in _NUMERIC_FIELDS else _num_or_str(value))
    return json.dumps(values, ensure_ascii=False, sort_keys=True)


def _num_or_str(value: Any) -> Any:
    try:
        f = float(value)
        return int(f) if f.is_integer() else f
    except (TypeError, ValueError):
        return _as_str(value)


def group_label(rule: Any, alert: Any) -> str:
    """Human readable group summary such as 'src_ip=10.0.0.1 dst_ip=10.0.0.2'."""
    fields = list(rule.group_by or [])
    parts = []
    for field in fields:
        value = get_field(alert, field) if field in ALLOWED_FIELDS else None
        if isinstance(value, (list, tuple, set)):
            text = ",".join(sorted(_as_str(v) for v in value))
        elif value is None:
            text = "-"
        else:
            text = _as_str(value)
        parts.append(f"{field}={text}")
    return " ".join(parts) or "all"


BUILTIN_RULES: list[dict[str, Any]] = [
    {
        "name": "暴力破解多告警聚合",
        "description": "同一源/目的 IP 对在 30 分钟内产生 5 条以上暴力破解类告警时自动创建事件。",
        "enabled": True,
        "priority": 10,
        "conditions": {
            "operator": "and",
            "items": [{"field": "alert_type", "op": "contains", "value": "brute"}],
        },
        "group_by": ["src_ip", "dst_ip"],
        "window_seconds": 1800,
        "min_alerts": 5,
        "severity": "high",
        "attack_type": "brute_force",
        "mitre_stages": ["credential_access", "lateral_movement"],
    },
    {
        "name": "横向移动与 C2 关联",
        "description": "同一源 IP 在 15 分钟内出现 3 条横向移动或命令控制阶段告警时聚合为事件。",
        "enabled": True,
        "priority": 20,
        "conditions": {
            "operator": "and",
            "items": [
                {
                    "field": "kill_chain_phase",
                    "op": "in",
                    "value": ["lateral_movement", "command_and_control"],
                }
            ],
        },
        "group_by": ["src_ip"],
        "window_seconds": 900,
        "min_alerts": 3,
        "severity": "critical",
        "attack_type": "lateral_movement",
        "mitre_stages": ["lateral_movement", "command_and_control"],
    },
    {
        "name": "同会话高危告警聚合",
        "description": "同一源/目的 IP 对在 10 分钟内出现 8 条以上非手工录入的高/严重告警时聚合。",
        "enabled": True,
        "priority": 30,
        "conditions": {
            "operator": "and",
            "items": [
                {"field": "severity", "op": "in", "value": ["high", "critical"]},
                {"field": "source", "op": "ne", "value": "manual"},
            ],
        },
        "group_by": ["src_ip", "dst_ip"],
        "window_seconds": 600,
        "min_alerts": 8,
        "severity": "high",
        "attack_type": "high_risk_burst",
        "mitre_stages": [],
    },
]


def ensure_builtin_rules(db: Session) -> int:
    """Insert builtin rules that are missing (by name). Existing rows are left untouched."""
    # Check by name across ALL rules (the name column is UNIQUE).  A rule
    # renamed from builtin or an operator rule that happens to use a builtin
    # name must not trigger UniqueViolation at startup.
    existing = {
        row[0]
        for row in db.execute(select(CorrelationRule.name)).all()
    }
    created = 0
    for spec in BUILTIN_RULES:
        if spec["name"] in existing:
            continue
        db.add(
            CorrelationRule(
                name=spec["name"],
                description=spec["description"],
                enabled=spec["enabled"],
                priority=spec["priority"],
                conditions=spec["conditions"],
                group_by=spec["group_by"],
                window_seconds=spec["window_seconds"],
                min_alerts=spec["min_alerts"],
                severity=spec["severity"],
                attack_type=spec["attack_type"],
                mitre_stages=spec["mitre_stages"],
                is_builtin=True,
                created_by=None,
            )
        )
        created += 1
    if created:
        db.flush()
    return created
