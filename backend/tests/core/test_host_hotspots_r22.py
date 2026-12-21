"""Pure equivalence checks for the r22 per-window compiled evaluators."""
from types import SimpleNamespace

import pytest

from app.domains.incidents import rules


def _alert(**values):
    base = dict(
        alert_type="brute", severity="high", src_ip="192.0.2.10",
        dst_ip="203.0.113.5", src_port=12345, dst_port=443,
        false_positive=False, status="new", tags=["WEB", "brute"],
        description="Login brute attempt", confidence=0.75,
    )
    base.update(values)
    return SimpleNamespace(**base)


@pytest.mark.parametrize("conditions", [
    {"operator": "and", "items": [
        {"field": "alert_type", "op": "contains", "value": "BRUTE"},
        {"field": "src_ip", "op": "startswith", "value": "192.0.2."},
    ]},
    {"operator": "or", "items": [
        {"field": "tags", "op": "contains", "value": " web "},
        {"field": "severity", "op": "eq", "value": "CRITICAL"},
    ]},
    {"operator": "and", "items": [
        {"field": "false_positive", "op": "eq", "value": "false"},
        {"field": "dst_port", "op": "in", "value": [80, 443]},
        {"field": "status", "op": "ne", "value": "closed"},
    ]},
    {"operator": "or", "items": [
        {"field": "not_allowed", "op": "eq", "value": "x"},
        {"field": "alert_type", "op": "contains", "value": "nothing"},
    ]},
    {},
])
def test_compiled_conditions_match_public_evaluator(conditions):
    compiled = rules.compile_conditions(conditions)
    variants = [
        _alert(), _alert(alert_type="Other"), _alert(src_ip="198.51.100.1"),
        _alert(severity="critical"), _alert(false_positive=True),
        _alert(dst_port=22), _alert(status="closed"),
        _alert(alert_type=None, severity=None, tags=None, src_ip=None),
    ]
    for alert in variants:
        assert compiled(alert) is rules.evaluate_conditions(conditions, alert)


@pytest.mark.parametrize("group_by", [
    [], ["src_ip"], ["src_ip", "dst_ip"], ["false_positive", "dst_port"],
    ["severity", "status", "tags"], ["unknown-field"], ["confidence", "dst_port"],
])
def test_compiled_group_key_matches_public_formatter(group_by):
    rule = SimpleNamespace(group_by=group_by)
    compiled = rules.compile_group_key(group_by)
    variants = [
        _alert(), _alert(severity="HIGH", tags=["Brute", "web"]),
        _alert(false_positive=True, dst_port="443", confidence=1),
        _alert(src_ip=None, dst_ip=None, tags=None, confidence=0.75),
    ]
    for alert in variants:
        assert compiled(alert) == rules.compute_group_key(rule, alert)
