#!/usr/bin/env python3
"""Storage/query benchmark harness for t6 (performance + storage architecture).

Generates a deterministic *synthetic* SQLite database shaped like the real host
(~7M flows / ~97% inside 24h / ~560k src-dst pairs / ~666k five-key groups /
100k alerts / 2000 assets) and measures the slow backend entry points through
their service functions (no HTTP layer). It is NOT production telemetry; use it
to compare before/after on the same database file (same anchor window).

Usage (run from repo root, always with -B):
  python -B src/scripts/bench_storage.py generate --db output/bench/t6-storage/ndr.db
  python -B src/scripts/bench_storage.py run --db output/bench/t6-storage/ndr.db --label before --out output/bench/t6-storage/before.json
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import random
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND = REPO_ROOT / "src" / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

DEFAULT_DB = REPO_ROOT / "output" / "bench" / "t6-storage" / "ndr.db"
TRIM_KEYS = {"generated_at", "updated_at", "created_at", "took_ms", "elapsed_ms"}

# Distinct (protocol, app_protocol, direction) variants -> at most 8 five-key
# groups per (src, dst) pair. Pairs with p % 5 == 0 get a second variant, so
# 556k pairs yield ~667k five-key groups, matching the real host shape.
VARIANTS = [
    ("TCP", "TLS", "outbound", 443),
    ("TCP", "HTTP", "outbound", 80),
    ("UDP", "DNS", "outbound", 53),
    ("TCP", "SSH", "outbound", 22),
    ("TCP", "Unknown", "inbound", 0),
    ("UDP", "QUIC", "outbound", 443),
    ("TCP", "MySQL", "outbound", 3306),
    ("TCP", "SMB", "lateral", 445),
]
COMMON_SPORTS = (443, 80, 53, 22, 445, 3389, 8080, 8443)
PUBLIC_FIRST_OCTETS = (1, 5, 8, 14, 23, 31, 36, 45, 52, 58, 61, 77, 91, 103, 111, 118, 125, 139, 162, 180, 202, 211, 218)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _naive_utc(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None)


def _build_pools(seed: int, pair_count: int):
    rng = random.Random(seed)
    n_int = 2000
    internal_src = [f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}" for i in range(n_int)]
    pub = []
    seen_pub: set[str] = set()
    while len(pub) < 6000:
        a = PUBLIC_FIRST_OCTETS[rng.randrange(len(PUBLIC_FIRST_OCTETS))]
        ip = f"{a}.{rng.randrange(256)}.{rng.randrange(256)}.{1 + rng.randrange(254)}"
        if ip in seen_pub:
            continue
        seen_pub.add(ip)
        pub.append(ip)
    public_src = pub[:1500]
    public_dst = pub[1500:6500]
    internal_dst = internal_src[:32]
    src_pool = internal_src + public_src
    dst_pool = public_dst + internal_dst
    n_public_dst = len(public_dst)
    n_public_src = len(public_src)
    n_internal_dst = len(internal_dst)
    seen: set[tuple[int, int]] = set()
    ps: list[int] = []
    pd: list[int] = []
    while len(ps) < pair_count:
        if rng.random() < 0.92:
            si = rng.randrange(n_int)
        else:
            si = n_int + rng.randrange(n_public_src)
        if rng.random() < 0.98:
            di = rng.randrange(n_public_dst)
        else:
            di = n_public_dst + rng.randrange(n_internal_dst)
        key = (si, di)
        if key in seen:
            continue
        seen.add(key)
        ps.append(si)
        pd.append(di)
    return src_pool, dst_pool, ps, pd, n_int


def generate(db_path: Path, flows: int, alerts: int, assets: int, seed: int, anchor: datetime | None = None, fast_load: bool = False) -> dict:
    from sqlalchemy import create_engine, text
    from app.models import Base
    import app.models  # noqa: F401 - register every model on Base.metadata
    from app.models.alert import Alert
    from app.models.asset import Asset
    from app.models.traffic import Flow

    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        raise SystemExit(f"refusing to overwrite existing db without --rebuild: {db_path}")
    anchor = (anchor or utcnow()).astimezone(timezone.utc)
    anchor_naive = _naive_utc(anchor)
    engine = create_engine(f"sqlite:///{db_path.as_posix()}")
    t0 = time.perf_counter()
    raw = engine.raw_connection()
    try:
        cur = raw.cursor()
        cur.execute("PRAGMA journal_mode=OFF")
        cur.execute("PRAGMA synchronous=OFF")
        cur.execute("PRAGMA temp_store=MEMORY")
        cur.execute("PRAGMA cache_size=-131072")
        cur.close()
        raw.commit()
    finally:
        raw.close()
    Base.metadata.create_all(engine)
    print(f"[gen] schema ready in {time.perf_counter() - t0:.1f}s -> {db_path}", flush=True)
    # --fast-load: maintaining 16 Flow indexes row-by-row inside one 7M-row
    # transaction dominates the load time. Deferring them to one sorted build
    # per index after the rows are in produces the same rows and indexes.
    deferred_index_sql: list[str] = []
    if fast_load:
        with engine.begin() as conn:
            for name, sql in conn.exec_driver_sql(
                "SELECT name, sql FROM sqlite_master WHERE type='index' "
                "AND tbl_name IN ('flows','alerts') AND sql IS NOT NULL"
            ).all():
                conn.exec_driver_sql(f'DROP INDEX IF EXISTS "{name}"')
                deferred_index_sql.append(sql)
        print(f"[gen] fast-load: deferred {len(deferred_index_sql)} flow/alert indexes", flush=True)

    pair_count = max(1000, int(flows * 0.0794))
    src_pool, dst_pool, ps, pd, n_int = _build_pools(seed, pair_count)
    print(f"[gen] pairs={pair_count} src_pool={len(src_pool)} dst_pool={len(dst_pool)}", flush=True)

    assets = min(assets, n_int)
    asset_rows = [
        {"ip": src_pool[i], "hostname": f"bench-host-{i:04d}", "is_internal": True, "status": "active"}
        for i in range(assets)
    ]

    rng = random.Random(seed + 7)
    insert_flow = Flow.__table__.insert()
    chunk_size = 25_000
    chunk: list[dict] = []
    next_log = 500_000
    t1 = time.perf_counter()
    with engine.begin() as conn:
        if asset_rows:
            conn.execute(Asset.__table__.insert(), asset_rows)
        for i in range(flows):
            p = rng.randrange(pair_count)
            si = ps[p]
            di = pd[p]
            vi = p % 8
            if p % 5 == 0 and rng.random() < 0.35:
                vi = (p + 3) % 8
            proto, app, direction, dport = VARIANTS[vi]
            ms_ago = rng.randrange(86_400_000) if rng.random() < 0.97 else 86_400_000 + rng.randrange(21_600_000)
            st = anchor_naive - timedelta(milliseconds=ms_ago)
            duration_ms = float(rng.randrange(1, 600_000))
            b = int(60 + math.exp(rng.gauss(7.0, 1.6)))
            if b > 5_000_000:
                b = 5_000_000
            pkts = max(1, b // 800)
            alert_count = rng.randrange(1, 4) if rng.random() < 0.02 else 0
            row = {
                "src_ip": src_pool[si],
                "src_port": COMMON_SPORTS[rng.randrange(len(COMMON_SPORTS))] if rng.random() < 0.5 else rng.randrange(1024, 65535),
                "dst_ip": dst_pool[di],
                "dst_port": dport or rng.randrange(1024, 65535),
                "protocol": proto,
                "app_protocol": app,
                "direction": direction,
                "start_time": st,
                "end_time": st + timedelta(milliseconds=duration_ms),
                "duration_ms": duration_ms,
                "packets_fwd": max(1, int(pkts * 0.6)),
                "packets_rev": pkts - max(1, int(pkts * 0.6)),
                "bytes_fwd": int(b * 0.6),
                "bytes_rev": b - int(b * 0.6),
                "packets_total": pkts,
                "bytes_total": b,
                "src_asset_id": (si + 1) if si < n_int and si < assets else None,
                "dst_asset_id": None,
                "alert_count": alert_count,
                "risk_score": float(alert_count * 12.5),
            }
            chunk.append(row)
            if len(chunk) >= chunk_size:
                conn.execute(insert_flow, chunk)
                chunk.clear()
                if i + 1 >= next_log:
                    print(f"[gen] flows {i + 1}/{flows} in {time.perf_counter() - t1:.1f}s", flush=True)
                    next_log += 500_000
        if chunk:
            conn.execute(insert_flow, chunk)
            chunk.clear()
        print(f"[gen] flows inserted: {flows} in {time.perf_counter() - t1:.1f}s", flush=True)

        # Alerts: recent window + a small amount of older data.
        severities = ("critical", "high", "medium", "low", "info")
        statuses = ("new", "acknowledged", "investigating", "resolved", "closed", "false_positive")
        sources = ("ids", "av", "behavior", "intel", "anomaly", "correlation", "manual")
        engines = ("signature", "av", "behavior", "ioc", "dga", "tls_anomaly", "correlation")
        alert_types = ("sqli", "xss", "scan", "brute_force", "trojan", "c2", "exfil", "anomaly", "malware")
        rng2 = random.Random(seed + 11)
        alert_rows = []
        for i in range(alerts):
            status = statuses[rng2.randrange(len(statuses))]
            last_seen = anchor_naive - timedelta(milliseconds=rng2.randrange(86_400_000)) if rng2.random() < 0.9 else anchor_naive - timedelta(hours=24 + rng2.randrange(48))
            first_seen = last_seen - timedelta(seconds=rng2.randrange(1, 172800))
            resolved_at = None
            if status in ("resolved", "closed") or (status == "false_positive"):
                resolved_at = first_seen + timedelta(seconds=rng2.randrange(10, 7200))
                if resolved_at > anchor_naive:
                    resolved_at = anchor_naive - timedelta(seconds=1)
            p = rng2.randrange(pair_count)
            alert_rows.append({
                "alert_uid": f"BENCH-ALERT-{i:07d}",
                "title": f"bench alert {i}",
                "severity": severities[rng2.randrange(len(severities))],
                "status": status,
                "source": sources[rng2.randrange(len(sources))],
                "engine": engines[rng2.randrange(len(engines))],
                "alert_type": alert_types[rng2.randrange(len(alert_types))],
                "src_ip": src_pool[ps[p]],
                "dst_ip": dst_pool[pd[p]],
                "confidence": round(rng2.random(), 2),
                "false_positive": bool(status == "false_positive"),
                "assignee_id": None if rng2.random() < 0.6 else rng2.randrange(1, 12),
                "incident_id": None if rng2.random() < 0.85 else rng2.randrange(1, 500),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "created_at": first_seen,
                "updated_at": last_seen,
                "resolved_at": resolved_at,
                "evidence": {},
                "tags": [],
            })
        for off in range(0, len(alert_rows), 5000):
            conn.execute(Alert.__table__.insert(), alert_rows[off:off + 5000])
        print(f"[gen] alerts inserted: {alerts}", flush=True)

    if fast_load:
        t_idx = time.perf_counter()
        with engine.begin() as conn:
            for sql in deferred_index_sql:
                conn.exec_driver_sql(sql)
        print(f"[gen] fast-load: built {len(deferred_index_sql)} indexes in {time.perf_counter() - t_idx:.1f}s", flush=True)

    elapsed = time.perf_counter() - t0
    with engine.connect() as conn:
        conn.exec_driver_sql("ANALYZE")
        flows_n = conn.exec_driver_sql("SELECT COUNT(*) FROM flows").scalar()
        alerts_n = conn.exec_driver_sql("SELECT COUNT(*) FROM alerts").scalar()
    engine.dispose()
    meta = {
        "anchor": anchor.isoformat(),
        "flows": flows_n,
        "alerts": alerts_n,
        "assets": assets,
        "seed": seed,
        "pair_pool": pair_count,
        "generated_at": utcnow().isoformat(),
        "generate_seconds": round(elapsed, 1),
        "db_bytes": db_path.stat().st_size,
        "fast_load": fast_load,
    }
    Path(str(db_path) + ".meta.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"[gen] done in {elapsed:.1f}s: flows={flows_n} alerts={alerts_n} size={meta['db_bytes'] / 1e6:.1f}MB", flush=True)
    return meta


# ---------------------------------------------------------------------------
# Benchmark runner
# ---------------------------------------------------------------------------

def _strip(value):
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in TRIM_KEYS}
    if isinstance(value, list):
        return [_strip(v) for v in value]
    return value


def _digest(value) -> str:
    payload = json.dumps(_strip(value), sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _install_legacy_search_sql(search) -> None:
    """Re-instate the pre-t6 search SQL shapes for an honest before/after run.

    Only two things changed in the search domain for t6:
    * facets: one GROUP BY per field (6 scans for flows) instead of one CTE +
      UNION ALL statement with ROW_NUMBER top-N;
    * _run_scope total: COUNT(*) OVER () instead of an uncorrelated scalar
      count subquery.
    The legacy helpers below mirror those previous statements so that the
    "before" JSON is measured on the same database with the same process.
    """
    from sqlalchemy import String, cast, func, select

    def legacy_facet_top_rows(db, model, fields, conds):
        out: dict[str, list[dict]] = {}
        for name, col in fields:
            c = cast(col, String)
            stmt = (
                select(col, func.count())
                .where(*conds, col.isnot(None), c != "")
                .group_by(col)
                .order_by(func.count().desc(), c.asc())
                .limit(search.FACET_LIMIT)
            )
            out[name] = [
                {"value": search._facet_value(value), "count": int(n)}
                for value, n in db.execute(stmt).all()
            ]
        return out

    def legacy_run_scope(db, scope, filters, start, end, tokens, *, limit, offset=0, sort=None):
        model = search._MODELS[scope]
        conds = search.scope_conditions(scope, filters, start, end, tokens)
        total_col = func.count().over().label("__scope_total")
        stmt = (
            select(model, total_col)
            .where(*conds)
            .order_by(*search.order_by_for(scope, sort))
            .limit(limit)
            .offset(offset)
        )
        result = list(db.execute(stmt))
        if result:
            return [row[0] for row in result], int(result[0][1] or 0)
        if offset:
            total = int(
                db.execute(select(func.count()).select_from(model).where(*conds)).scalar_one() or 0
            )
            return [], total
        return [], 0

    search._facet_top_rows = legacy_facet_top_rows
    search._run_scope = legacy_run_scope


def run_bench(
    db_path: Path,
    label: str,
    out_path: Path | None,
    selected: set[str] | None,
    repeat: int,
    legacy: bool = False,
    case_timeout: float = 0.0,
) -> dict:
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker
    from app.domains.dashboards import service as dash
    from app.domains.incidents import service as incidents
    from app.domains.search import service as search
    from app.models import Base
    import app.models  # noqa: F401

    if legacy:
        _install_legacy_search_sql(search)

    meta = json.loads(Path(str(db_path) + ".meta.json").read_text(encoding="utf-8"))
    anchor = datetime.fromisoformat(meta["anchor"])
    start_dt = anchor - timedelta(hours=24)
    end_dt = anchor
    start_s = start_dt.isoformat()
    end_s = end_dt.isoformat()

    os.environ["NDR_DASHBOARD_CACHE_TTL"] = "0"  # measure cold builds, not cache hits
    os.environ["NDR_CACHE_BACKEND"] = "memory"
    dash.clear_cache()

    engine = create_engine(f"sqlite:///{db_path.as_posix()}", connect_args={"timeout": 30})
    Session = sessionmaker(bind=engine)
    counter = {"n": 0}

    def _on_execute(*args, **kwargs):
        counter["n"] += 1

    event.listen(engine, "before_cursor_execute", _on_execute)

    def case_traffic(s):
        return dash.traffic(s, start=start_s, end=end_s)

    def case_geo(s):
        return dash.geo(s, start=start_s, end=end_s)

    def case_topology(s):
        return dash.topology(s, start=start_s, end=end_s, limit=80, include_probes=True)

    def case_alerts_stats(s):
        return incidents.alert_stats(s, start=start_s, end=end_s)

    def case_search_facets(s):
        return search.search_facets(s, ["flows"], search.SearchFilters(), start_dt, end_dt, [])

    def case_search_facets_q(s):
        f = search.SearchFilters(q="TLS")
        return search.search_facets(s, ["flows"], f, start_dt, end_dt, search.parse_query(f.q))

    def case_search_default(s):
        return search.search_all(s, search.SCOPES, search.SearchFilters(), start_dt, end_dt, [])

    def case_search_flows_page2(s):
        return search.search_single(s, "flows", search.SearchFilters(), start_dt, end_dt, [], page=2, page_size=50)

    cases = {
        "traffic_24h": case_traffic,
        "geo_24h": case_geo,
        "topology_24h": case_topology,
        "alerts_stats_24h": case_alerts_stats,
        "search_facets_flows_24h": case_search_facets,
        "search_facets_flows_q": case_search_facets_q,
        "search_default_all_24h": case_search_default,
        "search_flows_page2": case_search_flows_page2,
    }
    results: dict = {}
    for name, fn in cases.items():
        if selected and name not in selected:
            continue
        samples: list[float] = []
        digest = None
        queries = 0
        size = 0
        error = None
        for attempt in range(max(1, repeat)):
            dash.clear_cache()
            counter["n"] = 0
            session = Session()
            fired = {"v": False}
            timer = None
            if case_timeout and case_timeout > 0:
                # sqlite3.Connection.interrupt() is the only safe way to abort a
                # running statement (and a row-by-row fetch loop) on Windows.
                raw_conn = session.connection().connection.dbapi_connection

                def _interrupt(conn=raw_conn, flag=fired):
                    flag["v"] = True
                    try:
                        conn.interrupt()
                    except Exception:  # pragma: no cover - already closed
                        pass

                timer = threading.Timer(case_timeout, _interrupt)
                timer.daemon = True
                timer.start()
            t = time.perf_counter()
            try:
                value = fn(session)
            except Exception as exc:  # noqa: BLE001
                if timer is not None:
                    timer.cancel()
                error = (
                    f"TIMEOUT>{case_timeout}s (interrupted)"
                    if fired["v"]
                    else f"{type(exc).__name__}: {exc}"
                )
                session.rollback()
                elapsed = (time.perf_counter() - t) * 1000
                samples.append(round(elapsed, 2))
                print(f"[bench] {name} sample {attempt + 1} ERROR {error}", flush=True)
                session.close()
                break
            elapsed = (time.perf_counter() - t) * 1000
            if timer is not None:
                timer.cancel()
            samples.append(round(elapsed, 2))
            if fired["v"]:
                # search_facets/search_all catch per-scope exceptions and return
                # a degraded payload; never record that partial value as a
                # successful sample/digest.
                error = f"TIMEOUT>{case_timeout}s (interrupted; partial result discarded)"
                print(f"[bench] {name} sample {attempt + 1} {error}", flush=True)
                session.close()
                break
            queries += counter["n"]
            if digest is None:
                payload = json.dumps(value, ensure_ascii=False, default=str)
                digest = _digest(value)
                size = len(payload)
            print(f"[bench] {name} sample {attempt + 1}: {elapsed:.1f}ms sql={counter['n']}", flush=True)
            session.close()
        ordered = sorted(samples)
        median = ordered[len(ordered) // 2] if ordered else None
        results[name] = {
            "samples_ms": samples,
            "median_ms": median,
            "sql_statements_total": queries,
            "sql_statements_per_sample": (queries // len(samples)) if samples else None,
            "result_digest": digest,
            "result_json_bytes": size,
            "error": error,
        }
        print(f"[bench] {name}: median={median}ms digest={digest} error={error}", flush=True)

    with engine.connect() as conn:
        page_count = conn.exec_driver_sql("PRAGMA page_count").scalar()
        page_size = conn.exec_driver_sql("PRAGMA page_size").scalar()
        try:
            flow_n = conn.exec_driver_sql("SELECT COUNT(*) FROM flows").scalar()
            alert_n = conn.exec_driver_sql("SELECT COUNT(*) FROM alerts").scalar()
        except Exception:  # pragma: no cover
            flow_n = alert_n = None
    report = {
        "label": label,
        "measured_at": utcnow().isoformat(),
        "python": sys.version.split()[0],
        "db": {
            "path": str(db_path),
            "bytes": db_path.stat().st_size,
            "page_count": page_count,
            "page_size": page_size,
            "flows": flow_n,
            "alerts": alert_n,
            "anchor": meta["anchor"],
            "window_start": start_s,
            "window_end": end_s,
            "generation": meta,
        },
        "cache_ttl_env": os.environ.get("NDR_DASHBOARD_CACHE_TTL"),
        "legacy_search_sql": legacy,
        "repeat": repeat,
        "case_timeout_s": case_timeout,
        "cases": results,
    }
    engine.dispose()
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[bench] wrote {out_path}", flush=True)
    return report


def _compare(before_path: Path, after_path: Path) -> int:
    before = json.loads(before_path.read_text(encoding="utf-8"))
    after = json.loads(after_path.read_text(encoding="utf-8"))
    lines = [
        "| case | before ms | after ms | change | sql before->after | digest equal |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for name, b in before["cases"].items():
        a = after["cases"].get(name)
        if not a:
            continue
        bm, am = b.get("median_ms"), a.get("median_ms")
        if bm and am:
            change = f"{(am - bm) / bm * 100:+.1f}%"
        else:
            change = "n/a"
        equal = "yes" if b.get("result_digest") == a.get("result_digest") and b.get("result_digest") else "NO"
        lines.append(
            f"| {name} | {bm} | {am} | {change} | {b.get('sql_statements_per_sample')} -> {a.get('sql_statements_per_sample')} | {equal} |"
        )
    text = "\n".join(lines)
    print(text)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate", help="generate a synthetic benchmark database")
    g.add_argument("--db", type=Path, default=DEFAULT_DB)
    g.add_argument("--flows", type=int, default=7_000_000)
    g.add_argument("--alerts", type=int, default=100_000)
    g.add_argument("--assets", type=int, default=2000)
    g.add_argument("--seed", type=int, default=20261218)
    g.add_argument("--anchor", type=str, default=None, help="ISO UTC anchor (default: now)")
    g.add_argument("--rebuild", action="store_true")
    g.add_argument("--fast-load", action="store_true", help="defer flow/alert index creation until after the bulk insert")
    r = sub.add_parser("run", help="measure the storage benchmark cases")
    r.add_argument("--db", type=Path, default=DEFAULT_DB)
    r.add_argument("--label", type=str, default="run")
    r.add_argument("--out", type=Path, default=None)
    r.add_argument("--cases", type=str, default="")
    r.add_argument("--repeat", type=int, default=1)
    r.add_argument("--case-timeout", type=float, default=0.0, help="abort a case after N seconds (0 = no cap)")
    r.add_argument(
        "--legacy",
        action="store_true",
        help="use the pre-t6 search SQL shapes (per-field GROUP BY facets, COUNT(*) OVER total)",
    )
    c = sub.add_parser("compare", help="compare two result JSON files")
    c.add_argument("--before", type=Path, required=True)
    c.add_argument("--after", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "generate":
        if args.rebuild and args.db.exists():
            resolved = args.db.resolve()
            if REPO_ROOT not in resolved.parents:
                raise SystemExit(f"refusing to delete outside repo: {resolved}")
            for suffix in ("", "-wal", "-shm"):
                p = Path(str(resolved) + suffix)
                if p.exists():
                    p.unlink()
        anchor = datetime.fromisoformat(args.anchor) if args.anchor else None
        generate(args.db, args.flows, args.alerts, args.assets, args.seed, anchor, fast_load=args.fast_load)
        return 0
    if args.cmd == "run":
        selected = {x.strip() for x in args.cases.split(",") if x.strip()} or None
        run_bench(args.db, args.label, args.out, selected, args.repeat, legacy=args.legacy, case_timeout=args.case_timeout)
        return 0
    if args.cmd == "compare":
        return _compare(args.before, args.after)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
