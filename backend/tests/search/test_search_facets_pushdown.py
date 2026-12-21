"""t6: search facet pushdown and paged-total regression coverage.

The legacy facet shape ran one GROUP BY per field over the whole window (flows:
6 passes). `_facet_top_rows` materialises the filtered columns once and returns
the top-N of every field from a single statement. These tests pin the result to
the legacy per-field SQL (including tie-break order and empty-string exclusion)
and pin the paged total to the scalar-subquery shape.
"""
from __future__ import annotations

import threading
from datetime import timedelta

from sqlalchemy import String, cast, event, func, select

from app.core import utcnow
from app.core.db import engine
from app.domains.search import service as search
from app.domains.search.service import (
    FACET_LIMIT,
    SearchFilters,
    _facet_fields,
    _facet_top_rows,
    _facet_value,
    _run_scope,
    search_facets,
    scope_conditions,
)
from app.models.traffic import Flow


def _flow(*, start_time, app="TLS", protocol="TCP", direction="outbound",
          src="10.0.0.1", dst="198.51.100.1", dst_port=443) -> Flow:
    return Flow(
        src_ip=src,
        dst_ip=dst,
        protocol=protocol,
        app_protocol=app,
        direction=direction,
        dst_port=dst_port,
        start_time=start_time,
    )


def _legacy_facets(db, model, fields, conds):
    """Reference: the pre-t6 per-field GROUP BY implementation, verbatim."""
    out = {}
    for name, col in fields:
        txt = cast(col, String)
        rows = db.execute(
            select(col, func.count())
            .select_from(model)
            .where(*conds, col.isnot(None), txt != "")
            .group_by(col)
            .order_by(func.count().desc(), txt.asc())
            .limit(FACET_LIMIT)
        ).all()
        out[name] = [{"value": _facet_value(v), "count": int(c)} for v, c in rows]
    return out


def _seed_facet_flows(db):
    now = utcnow()
    rows: list[Flow] = []
    # app_protocol: A00 x5, A01 x4, then 13 single-count values -> top-10 keeps
    # A00, A01 and the lexicographically smallest 8 tied values (A02..A09).
    apps = ["A00"] * 5 + ["A01"] * 4 + [f"A{i:02d}" for i in range(2, 15)]
    for i, app in enumerate(apps):
        rows.append(
            _flow(
                start_time=now - timedelta(minutes=i),
                app=app,
                protocol="TCP" if i % 3 else "UDP",
                direction=["outbound", "inbound", "internal", "lateral"][i % 4],
                src=f"10.0.0.{i % 5}",
                dst=f"198.51.100.{i % 3}",
                dst_port=[443, 443, 80, 8080, 22, 0][i % 6],
            )
        )
    # Empty strings must be excluded from every facet (txt != '').
    rows.append(_flow(start_time=now - timedelta(seconds=1), app="", protocol="TCP", direction=""))
    db.add_all(rows)
    db.commit()


def test_facet_top_rows_single_statement_matches_legacy_groupby(db_session) -> None:
    _seed_facet_flows(db_session)
    now = utcnow()
    start = now - timedelta(hours=1)
    end = now + timedelta(hours=1)
    conds = scope_conditions("flows", SearchFilters(), start, end, [])
    fields = _facet_fields("flows")

    statements: list[str] = []
    owner_thread = threading.get_ident()

    def on_before_cursor(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        if threading.get_ident() != owner_thread:
            return
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", on_before_cursor)
    try:
        got = _facet_top_rows(db_session, Flow, fields, conds)
    finally:
        event.remove(engine, "before_cursor_execute", on_before_cursor)

    # One statement for all six flow facet fields instead of six GROUP BY passes.
    assert len(statements) == 1
    assert "UNION ALL" in statements[0].upper()

    expected = _legacy_facets(db_session, Flow, fields, conds)
    assert got == expected
    assert set(got) == {name for name, _ in fields}

    # Top-10 boundary + deterministic tie-break (count desc, text asc).
    assert [b["value"] for b in got["app_protocol"]] == ["A00", "A01"] + [f"A{i:02d}" for i in range(2, 10)]
    assert got["app_protocol"][0] == {"value": "A00", "count": 5}
    assert len(got["app_protocol"]) == FACET_LIMIT
    assert all(b["value"] != "" for blocks in got.values() for b in blocks)
    # dst_port is an integer column; values stay the same strings as before.
    assert all(isinstance(b["value"], str) for b in got["dst_port"])
    assert got["dst_port"] == expected["dst_port"]


def test_search_facets_flow_scope_is_one_statement_and_shape_kept(db_session) -> None:
    _seed_facet_flows(db_session)
    now = utcnow()
    start = now - timedelta(hours=1)
    end = now + timedelta(hours=1)
    statements: list[str] = []
    owner_thread = threading.get_ident()

    def on_before_cursor(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        if threading.get_ident() != owner_thread:
            return
        statements.append(statement)

    event.listen(engine, "before_cursor_execute", on_before_cursor)
    try:
        result = search_facets(db_session, ["flows"], SearchFilters(), start, end, [])
    finally:
        event.remove(engine, "before_cursor_execute", on_before_cursor)

    assert len(statements) == 1
    assert result["degraded"] is False
    assert result["scope"] == "all"
    assert set(result["facets"]["flows"]) == {name for name, _ in _facet_fields("flows")}
    assert result["facets"]["flows"]["app_protocol"][0]["count"] == 5


def test_paged_scope_total_matches_on_every_page(db_session) -> None:
    now = utcnow()
    db_session.add_all(
        [_flow(start_time=now - timedelta(minutes=i), app="TLS", dst=f"198.51.100.{i}") for i in range(23)]
    )
    db_session.commit()
    start = now - timedelta(hours=1)
    end = now + timedelta(hours=1)

    full = _run_scope(db_session, "flows", SearchFilters(), start, end, [], limit=100)
    assert full[1] == 23
    all_ids = [r.id for r in full[0]]
    assert len(all_ids) == 23

    first = _run_scope(db_session, "flows", SearchFilters(), start, end, [], limit=5, offset=0)
    assert first[1] == 23
    assert [r.id for r in first[0]] == all_ids[:5]

    third = _run_scope(db_session, "flows", SearchFilters(), start, end, [], limit=5, offset=10)
    assert third[1] == 23
    assert [r.id for r in third[0]] == all_ids[10:15]

    # Past the end: the page is empty but the total still reports all matches.
    empty = _run_scope(db_session, "flows", SearchFilters(), start, end, [], limit=5, offset=30)
    assert empty == ([], 23)

    # No match at all -> (empty, 0), no extra count statement.
    none = _run_scope(
        db_session, "flows", SearchFilters(), now + timedelta(hours=2), now + timedelta(hours=3), [], limit=5
    )
    assert none == ([], 0)
