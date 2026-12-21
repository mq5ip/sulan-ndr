"""r14-t7: correlation scans project only the whitelisted Alert columns.

The r9/r13 host profile showed incident correlation hydrating full Alert ORM
rows (including heavy evidence JSON) for every candidate in the unlinked
window.  ``_alert_lite_select`` must keep heavy / unused columns out of the
scan projection while retaining every field the rule engine, grouping and
clustering read; full ORM rows are only loaded for a cluster that is written.
"""
from __future__ import annotations

from sqlalchemy.dialects import postgresql

from app.domains.incidents import service as incidents_service


_HEAVY_OR_UNUSED = (
    "evidence",
    "note",
    "updated_at",
    "tags",  # selected as tags, but the JSON columns below must never appear
)
_JSON_HEAVY = ("evidence", "note")


def _compiled_sql(alert_id: int | None = None) -> str:
    return str(incidents_service._alert_lite_select(alert_id).compile(dialect=postgresql.dialect()))


def test_lite_projection_excludes_heavy_columns_and_keeps_condition_fields():
    sql = _compiled_sql()
    for heavy in _JSON_HEAVY:
        assert f"alerts.{heavy}" not in sql
    for required in (
        "alerts.id",
        "alerts.incident_id",
        "alerts.false_positive",
        "alerts.alert_uid",
        "alerts.title",
        "alerts.severity",
        "alerts.alert_type",
        "alerts.status",
        "alerts.src_ip",
        "alerts.src_port",
        "alerts.dst_ip",
        "alerts.dst_port",
        "alerts.protocol",
        "alerts.app_protocol",
        "alerts.kill_chain_phase",
        "alerts.mitre_tactic",
        "alerts.mitre_technique",
        "alerts.rule_sid",
        "alerts.tags",
        "alerts.first_seen",
        "alerts.last_seen",
        "alerts.created_at",
    ):
        assert required in sql, required


def test_lite_projection_by_id_filters_on_primary_key_only():
    sql = _compiled_sql(42)
    assert "alerts.id = " in sql
    assert "alerts.evidence" not in sql and "alerts.note" not in sql


def test_lite_columns_cover_rule_condition_and_timeline_fields():
    cols = {c.key for c in incidents_service._ALERT_LITE_COLUMNS}
    assert {"id", "incident_id", "false_positive", "alert_type", "severity", "src_ip", "dst_ip",
            "src_port", "dst_port", "protocol", "app_protocol", "kill_chain_phase",
            "mitre_tactic", "mitre_technique", "status", "tags", "title", "description",
            "alert_uid", "first_seen", "last_seen", "created_at"} <= cols
    assert "evidence" not in cols and "note" not in cols
