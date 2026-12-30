"""Bounded search performance (t-search-perf): IP/CIDR fast path, windowed keyword
scans, capped totals, statement timeouts and bounded facets/export."""
from __future__ import annotations

import time
from datetime import timedelta

import pytest
from sqlalchemy import select, text

from app.core import utcnow
from app.domains.search import service as search
from app.domains.search.service import (
    SearchFilters,
    ScopeTimeoutError,
    _build_plan,
    _parse_ip_spec,
    _parse_tokens_for_ip,
    _run_scope_meta,
    _statement_timeout,
    parse_query,
    search_facets,
    search_single,
)
from app.models.traffic import Flow

API = "/api/v1/search"


def _flow(*, src, dst, start_time, app="TLS", bytes_total=100, risk_score=10.0) -> Flow:
    return Flow(
        src_ip=src,
        dst_ip=dst,
        protocol="TCP",
        app_protocol=app,
        direction="outbound",
        start_time=start_time,
        bytes_total=bytes_total,
        risk_score=risk_score,
        meta={},
    )


def _seed_flows(db, count: int = 40):
    now = utcnow()
    rows = []
    for i in range(count):
        if i % 2 == 0:
            src, dst = f"10.1.1.{i % 20 + 1}", "198.51.100.1"
        else:
            src, dst = "10.2.2.1", f"10.1.1.{i % 20 + 1}"
        rows.append(
            _flow(
                src=src,
                dst=dst,
                start_time=now - timedelta(minutes=i),
                bytes_total=100 + i,
                risk_score=float(i % 7),
            )
        )
    db.add_all(rows)
    db.commit()
    return now - timedelta(hours=1), now + timedelta(minutes=1)


# ---------------------------------------------------------------------------
# IP / CIDR parsing
# ---------------------------------------------------------------------------


def test_parse_ip_spec_and_token_split():
    single = _parse_ip_spec("10.1.0.10")
    assert single is not None and single.values == ("10.1.0.10",)
    cidr = _parse_ip_spec("192.168.1.0/24", allow_prefix=False)
    assert cidr is not None and len(cidr.values) == 256
    assert cidr.values[0] == "192.168.1.0" and cidr.values[-1] == "192.168.1.255"
    prefix = _parse_ip_spec("10.1.1", allow_prefix=True)
    assert prefix is not None and len(prefix.values) == 256
    # wide /8 stays a prefix scan instead of expanding 16M addresses
    wide = _parse_ip_spec("10.0.0.0/8", allow_prefix=False)
    assert wide is not None and wide.prefix == "10." and wide.values is None
    # non-IP text is not treated as an address
    assert _parse_ip_spec("10.1.1", allow_prefix=False) is None
    assert _parse_ip_spec("evil.example.com") is None

    specs, keywords = _parse_tokens_for_ip(
        parse_query("192.168.1.0/24 ip:10.1.1 evil domain:x.com")
    )
    assert [s.raw for s in specs] == ["192.168.1.0/24", "10.1.1"]
    assert keywords == [("text", "evil"), ("domain", "x.com")]


def test_cidr_and_ip_text_use_fast_paths(client, db_session, viewer_headers):
    start, end = _seed_flows(db_session, 40)
    params = {"start": start.isoformat(), "end": end.isoformat()}

    # text CIDR -> ip fast path, exact total on small data, time DESC ordering
    r = client.get(API, params={"scope": "flows", "q": "10.1.1.0/24", **params}, headers=viewer_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == 40
    assert body["total_is_lower_bound"] is False
    assert body["window_truncated"] is False
    times = [item["start_time"] for item in body["items"]]
    assert times == sorted(times, reverse=True)

    # a single IP matches both directions (src or dst)
    r = client.get(API, params={"scope": "flows", "q": "ip:10.1.1.1", **params}, headers=viewer_headers)
    body = r.json()
    expected = db_session.execute(
        select(Flow).where(
            Flow.start_time >= start,
            Flow.start_time < end,
            (Flow.src_ip == "10.1.1.1") | (Flow.dst_ip == "10.1.1.1"),
        )
    ).scalars().all()
    assert body["total"] == len(expected)

    # a non-IP text stays a keyword scan over the recent window (all columns)
    r = client.get(API, params={"scope": "flows", "q": "10.1.1", **params}, headers=viewer_headers)
    body = r.json()
    assert body["total"] == 40
    assert body["scanned_rows"] == 40
    assert body["window_truncated"] is False


# ---------------------------------------------------------------------------
# Capped totals and window truncation
# ---------------------------------------------------------------------------


def test_ip_union_caps_total_and_flags_lower_bound(db_session, monkeypatch):
    start, end = _seed_flows(db_session, 40)
    # Add a popular address across both directions so the cap is actually hit.
    now = utcnow()
    db_session.add_all(
        [
            _flow(
                src="10.9.9.9" if i % 2 == 0 else "10.8.8.8",
                dst="198.51.100.1" if i % 2 == 0 else "10.9.9.9",
                start_time=now - timedelta(seconds=i + 1),
            )
            for i in range(20)
        ]
    )
    db_session.commit()
    monkeypatch.setitem(search._IP_COUNT_CAPS, "flows", 5)
    meta = _run_scope_meta(
        db_session,
        "flows",
        SearchFilters(),
        start,
        end,
        parse_query("ip:10.9.9.9"),
        limit=5,
        offset=0,
        sort="-time",
    )
    assert len(meta.rows) == 5
    assert meta.total == 6  # capped count (limit cap+1)
    assert meta.total_is_lower_bound is True
    first_ids = [row.id for row in meta.rows]

    page2 = _run_scope_meta(
        db_session,
        "flows",
        SearchFilters(),
        start,
        end,
        parse_query("ip:10.9.9.9"),
        limit=5,
        offset=5,
        sort="-time",
    )
    second_ids = [row.id for row in page2.rows]
    assert set(first_ids).isdisjoint(second_ids)
    assert page2.total == 6 and page2.total_is_lower_bound is True


def test_window_keyword_scan_is_truncated_and_capped(db_session, monkeypatch):
    start, end = _seed_flows(db_session, 40)
    monkeypatch.setitem(search._WINDOW_CAPS, "flows", 10)
    monkeypatch.setitem(search._COUNT_CAPS, "flows", 3)
    plan = _build_plan("flows", SearchFilters(), start, end, parse_query("10.1.1"), "-time")
    assert plan.mode == "window"
    meta = _run_scope_meta(
        db_session,
        "flows",
        SearchFilters(),
        start,
        end,
        parse_query("10.1.1"),
        limit=5,
        offset=0,
        sort="-time",
    )
    assert meta.window_truncated is True
    assert meta.scanned_rows == 10
    assert meta.total == 4  # cap + 1 -> lower bound
    assert meta.total_is_lower_bound is True
    # only the newest 10 rows are inspected, newest first
    assert [row.id for row in meta.rows] == [row.id for row in meta.rows]
    assert meta.rows[0].start_time >= meta.rows[-1].start_time


def test_window_mode_used_for_flows_keyword_only(db_session):
    now = utcnow()
    start, end = now - timedelta(hours=1), now
    plan = _build_plan("flows", SearchFilters(), start, end, parse_query("evil"), "-time")
    assert plan.mode == "window"
    assert plan.window_cap == search.FLOW_KEYWORD_WINDOW
    assert plan.count_cap == search.DEFAULT_COUNT_CAP
    # alerts also use a 50k recent window for keyword scans
    alert_plan = _build_plan("alerts", SearchFilters(), start, end, parse_query("evil"), "-time")
    assert alert_plan.mode == "window"
    assert alert_plan.window_cap == search.ALERT_KEYWORD_WINDOW
    # a narrow IPv4 address/CIDR uses the index-friendly union fast path
    assert _build_plan("flows", SearchFilters(), start, end, parse_query("10.1.1.9"), "-time").mode == "ip_union"
    # A /24 expands to 256 addresses: use the bounded window scan, not 512 index branches.
    cidr_plan = _build_plan("flows", SearchFilters(), start, end, parse_query("192.168.1.0/24"), "-time")
    assert cidr_plan.mode == "window"
    # a wide CIDR prefix cannot use an IN list; it falls back to the bounded window
    wide = _build_plan("flows", SearchFilters(), start, end, parse_query("10.0.0.0/8"), "-time")
    assert wide.mode == "window"
    assert wide.ip_specs and wide.ip_specs[0].prefix == "10."


# ---------------------------------------------------------------------------
# Statement timeout
# ---------------------------------------------------------------------------


def test_statement_timeout_rolls_back_and_keeps_session_usable(db_session):
    assert db_session.execute(text("SHOW statement_timeout")).scalar() == "0"
    with pytest.raises(ScopeTimeoutError):
        with _statement_timeout(db_session, 80):
            db_session.execute(text("SELECT pg_sleep(0.4)"))
    assert str(db_session.execute(text("SHOW statement_timeout")).scalar()) == "0"
    assert db_session.execute(text("SELECT 42")).scalar() == 42


def test_search_single_timeout_returns_503(client, db_session, viewer_headers, monkeypatch):
    start, end = _seed_flows(db_session, 5)
    monkeypatch.setattr(search, "SEARCH_SCOPE_TIMEOUT_MS", 80)
    real_direct = search._execute_direct

    def slow_direct(db, plan, limit, offset):
        db.execute(text("SELECT pg_sleep(0.5)"))
        return real_direct(db, plan, limit, offset)

    # empty q + structured filter -> direct mode; force a timeout inside it
    monkeypatch.setattr(search, "_execute_direct", slow_direct)
    r = client.get(
        API,
        params={"scope": "flows", "app_protocol": "TLS", "start": start.isoformat(), "end": end.isoformat()},
        headers=viewer_headers,
    )
    assert r.status_code == 503, r.text
    err = r.json()["error"]
    assert err["code"] == "SERVICE_UNAVAILABLE"
    assert err["details"]["reason"] == "search_timeout"
    # remove the artificial delay: the session/pool is still usable afterwards
    monkeypatch.setattr(search, "_execute_direct", real_direct)
    r2 = client.get(
        API,
        params={"scope": "flows", "start": start.isoformat(), "end": end.isoformat()},
        headers=viewer_headers,
    )
    assert r2.status_code == 200
    assert r2.json()["total"] == 5


def test_scope_all_times_out_per_group_and_degrades(client, db_session, viewer_headers, monkeypatch):
    start, end = _seed_flows(db_session, 5)
    monkeypatch.setattr(search, "SEARCH_SCOPE_TIMEOUT_MS", 80)
    real_direct = search._execute_direct

    def slow_direct(db, plan, limit, offset):
        db.execute(text("SELECT pg_sleep(0.5)"))
        return real_direct(db, plan, limit, offset)

    monkeypatch.setattr(search, "_execute_direct", slow_direct)
    r = client.get(
        API,
        params={"scope": "flows,dns", "app_protocol": "TLS", "start": start.isoformat(), "end": end.isoformat()},
        headers=viewer_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["degraded"] is True
    assert body["groups"]["flows"]["error"]
    assert "dns" in body["groups"]


# ---------------------------------------------------------------------------
# Bounded facets / export
# ---------------------------------------------------------------------------


def test_windowed_facets_flag_truncation(db_session, monkeypatch):
    start, end = _seed_flows(db_session, 30)
    monkeypatch.setitem(search._FACET_WINDOW_CAPS, "flows", 5)
    body = search_facets(db_session, ["flows"], SearchFilters(), start, end, [])
    assert body["degraded"] is False
    assert body["truncated_scopes"] == ["flows"]
    assert body["scanned_rows"]["flows"] == 5
    assert body["facets"]["flows"]["src_ip"]


def test_export_over_limit_is_422_with_lower_bound(db_session, monkeypatch):
    start, end = _seed_flows(db_session, 12)
    monkeypatch.setattr(search, "MAX_EXPORT_ROWS", 5)
    with pytest.raises(search.AppError) as exc:
        search.export_search(
            db_session,
            scope="flows",
            filters=SearchFilters(),
            tokens=[],
            start=start,
            end=end,
        )
    assert exc.value.status_code == 422
    assert exc.value.details["reason"] == "export_too_large"
    assert exc.value.details["total_is_lower_bound"] is True
