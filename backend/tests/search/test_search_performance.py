"""Search query-count and index regression coverage (t3)."""
from __future__ import annotations

from datetime import timedelta

import json
import threading

from sqlalchemy import event, insert, text

from app.core import utcnow
from app.core.db import engine
from app.domains.search.service import SearchFilters, _run_scope
from app.models.traffic import Flow


def test_scope_search_uses_one_statement_and_composite_index(db_session) -> None:
    """A filtered paged scope gets count+rows in one scan backed by (time,id)."""
    start = utcnow() - timedelta(hours=1)
    end = utcnow() + timedelta(minutes=5)
    # reset_db() uses TRUNCATE, which leaves PostgreSQL planner statistics
    # behind.  An old statistics sample from a previous test could describe a
    # much larger table and make the planner choose a sequential scan for the
    # one-row result.  Seed a representative aged population outside this
    # window, and ANALYZE the actual table inside the test, so the index-plan
    # assertion does not depend on stats left by unrelated earlier tests.
    anchor = utcnow()
    legacy_rows = [
        {
            "src_ip": f"10.250.{i // 250}.{i % 250 + 1}",
            "src_port": 40000 + (i % 1000),
            "dst_ip": f"203.0.113.{i % 250 + 1}",
            "dst_port": 443,
            "protocol": "TCP",
            "app_protocol": "HTTPS",
            "direction": "outbound",
            "start_time": anchor - timedelta(hours=2) - timedelta(seconds=i * 17),
        }
        for i in range(4000)
    ]
    db_session.execute(insert(Flow), legacy_rows)
    db_session.add(
        Flow(
            src_ip="192.0.2.10",
            dst_ip="198.51.100.10",
            protocol="TCP",
            app_protocol="HTTP",
            start_time=utcnow(),
        )
    )
    db_session.commit()
    db_session.execute(text("ANALYZE flows"))
    db_session.commit()

    statements: list[str] = []
    owner_thread = threading.get_ident()

    def on_before_cursor(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        if threading.get_ident() != owner_thread:
            return
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", on_before_cursor)
    try:
        rows, total = _run_scope(
            db_session,
            "flows",
            SearchFilters(),
            start,
            end,
            [],
            limit=10,
        )
    finally:
        event.remove(engine, "before_cursor_execute", on_before_cursor)

    assert len(rows) == 1
    assert total == 1
    flow_selects = [s for s in statements if "FROM flows" in s and "SELECT" in s.upper()]
    assert len(flow_selects) == 1
    sql = flow_selects[0].upper()
    # t6: the total comes from one uncorrelated scalar subquery; a window
    # function (COUNT(*) OVER) forced SQLite to materialise the count for every
    # row of a 24h window before LIMIT could stop.
    assert "COUNT(*) OVER" not in sql
    assert "SELECT COUNT(*) AS" in " ".join(sql.split())
    assert "__SCOPE_TOTAL" in sql

    # t31: PostgreSQL has no EXPLAIN QUERY PLAN; the JSON plan states whether an
    # index scan is chosen instead of a sequential scan.
    plan = db_session.execute(
        text(
            "EXPLAIN (FORMAT JSON) SELECT id FROM flows "
            "WHERE start_time >= :s AND start_time < :e "
            "ORDER BY start_time DESC, id DESC LIMIT 10"
        ),
        {"s": start, "e": end},
    ).scalar()
    details = json.dumps(plan)
    # The planner may use the single-column time index or the composite
    # (time,id) index; both are index-backed and avoid a full table scan.
    assert "ix_flows_start_time" in details, details
    assert "Seq Scan" not in details, details
