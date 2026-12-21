"""Subnet batch asset creation: CIDR expansion, cap, skip-existing, RBAC, audit, risk."""
from __future__ import annotations

from sqlalchemy import event, func, select

from app.core import utcnow
from app.core.db import engine
from app.domains.assets import schemas as asset_schemas
from app.domains.assets import service as asset_service
from app.models.alert import Alert
from app.models.asset import Asset
from app.models.auth import AuditLog

API = "/api/v1/assets"
BATCH = f"{API}/batch-subnet"


def _batch(client, headers, **body):
    payload = {"cidr": "192.168.10.0/30"}
    payload.update(body)
    return client.post(BATCH, json=payload, headers=headers)


def _create(client, headers, **body):
    payload = {"ip": "10.0.0.1"}
    payload.update(body)
    return client.post(API, json=payload, headers=headers)


def _asset_count(db) -> int:
    return int(db.scalar(select(func.count()).select_from(Asset)) or 0)


def test_subnet_host_count_matches_stdlib_and_cap_value():
    assert asset_schemas.MAX_SUBNET_HOSTS == 1024
    for cidr in (
        "192.168.0.0/24",
        "192.168.0.0/30",
        "192.168.0.0/31",
        "192.168.0.0/32",
        "2001:db8:1::/126",
        "2001:db8:1::/127",
        "2001:db8:1::/128",
    ):
        net = asset_schemas.parse_cidr(cidr)
        assert asset_schemas.subnet_host_count(net) == len(list(net.hosts())), cidr
    # large ranges are counted arithmetically (never expanded)
    assert asset_schemas.subnet_host_count(asset_schemas.parse_cidr("10.0.0.0/8")) == 2**24 - 2
    assert asset_schemas.subnet_host_count(asset_schemas.parse_cidr("2001:db8::/64")) == 2**64 - 1
    assert asset_schemas.subnet_host_count(asset_schemas.parse_cidr("2001:db8::/118")) == 1023
    assert asset_schemas.subnet_host_count(asset_schemas.parse_cidr("2001:db8::/117")) == 2047
    assert asset_schemas.subnet_host_count(asset_schemas.parse_cidr("10.0.0.0/22")) == 1022


def test_batch_subnet_creates_hosts_and_applies_shared_fields(client, analyst_headers, db_session):
    r = _batch(
        client,
        analyst_headers,
        cidr="192.168.10.0/30",
        device_type="server",
        importance="high",
        owner="张三",
        department="运维部",
        group_name="生产区",
        tags=["web", " prod ", "web"],
        is_internal=True,
        status="confirmed",
        notes="批量网段导入",
        hostname="web-batch",
        os_guess="Linux 5.x",
        vendor="Dell",
        model="R750",
        discovery_sources=["flows"],
        services=[{"port": 443, "protocol": "tcp"}],
        extra={"rack": "A1"},
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["cidr"] == "192.168.10.0/30"
    assert body["host_count"] == 2
    assert body["created_count"] == 2
    assert body["skipped_existing"] == 0
    assert body["skipped_ips"] == []
    assert body["created_truncated"] is False
    created = body["created"]
    # network (.0) and broadcast (.3) are excluded
    assert [a["ip"] for a in created] == ["192.168.10.1", "192.168.10.2"]
    for asset in created:
        assert asset["device_type"] == "server"
        assert asset["importance"] == "high"
        assert asset["owner"] == "张三"
        assert asset["department"] == "运维部"
        assert asset["group_name"] == "生产区"
        assert asset["tags"] == ["web", "prod"]
        assert asset["is_internal"] is True
        assert asset["status"] == "confirmed"
        assert asset["notes"] == "批量网段导入"
        assert asset["hostname"] == "web-batch"
        assert asset["os_guess"] == "Linux 5.x"
        assert asset["vendor"] == "Dell"
        assert asset["model"] == "R750"
        assert asset["discovery_sources"] == ["flows"]
        assert asset["services"] == [{"port": 443, "protocol": "tcp"}]
        assert asset["extra"] == {"rack": "A1"}
        assert asset["risk_score"] == 3.0  # importance=high, internal, no signals
        assert asset["risk_level"] == "low"
        assert asset["alert_count"] == 0
        assert asset["incident_count"] == 0
    # each created asset owns its JSON containers (no shared mutable state)
    assert created[0]["tags"] is not created[1]["tags"]
    assert created[0]["extra"] is not created[1]["extra"]

    db_session.expire_all()
    rows = db_session.scalars(select(Asset).order_by(Asset.id)).all()
    assert [a.ip for a in rows] == ["192.168.10.1", "192.168.10.2"]
    assert all(a.status == "confirmed" and a.risk_score == 3.0 for a in rows)

    # ordinary POST /assets keeps its uniqueness behavior against batch-created rows
    dup = _create(client, analyst_headers, ip="192.168.10.1")
    assert dup.status_code == 409
    assert dup.json()["error"]["details"]["ip"] == "192.168.10.1"
    single = _create(client, analyst_headers, ip="192.168.10.20")
    assert single.status_code == 201, single.text
    assert _asset_count(db_session) == 3


def test_batch_subnet_skips_existing_without_overwrite(client, analyst_headers, db_session):
    seed = _create(
        client,
        analyst_headers,
        ip="10.10.0.2",
        hostname="keep-me",
        owner="原负责人",
        importance="critical",
        notes="original",
    )
    assert seed.status_code == 201, seed.text
    seed_id = seed.json()["id"]
    assert seed.json()["risk_score"] == 5.0  # importance=critical

    r = _batch(
        client,
        analyst_headers,
        cidr="10.10.0.0/29",
        device_type="workstation",
        importance="low",
        owner="批量",
        tags=["batch"],
        notes="batch note",
    )
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 6
    assert body["created_count"] == 5
    assert body["skipped_existing"] == 1
    assert body["skipped_ips"] == ["10.10.0.2"]
    assert [a["ip"] for a in body["created"]] == [
        "10.10.0.1",
        "10.10.0.3",
        "10.10.0.4",
        "10.10.0.5",
        "10.10.0.6",
    ]

    db_session.expire_all()
    kept = db_session.get(Asset, seed_id)
    assert kept.hostname == "keep-me"
    assert kept.owner == "原负责人"
    assert kept.importance == "critical"
    assert kept.notes == "original"
    assert kept.device_type == "unknown"
    assert kept.tags == []
    assert kept.risk_score == 5.0
    assert _asset_count(db_session) == 6

    # second run: every host exists -> nothing created, nothing overwritten
    again = _batch(client, analyst_headers, cidr="10.10.0.0/29", owner="第二次", importance="high")
    assert again.status_code == 201, again.text
    b2 = again.json()
    assert b2["created_count"] == 0
    assert b2["created"] == []
    assert b2["created_truncated"] is False
    assert b2["skipped_existing"] == 6
    assert b2["skipped_ips"] == [f"10.10.0.{i}" for i in range(1, 7)]
    db_session.expire_all()
    assert _asset_count(db_session) == 6
    assert db_session.get(Asset, seed_id).owner == "原负责人"
    first_created = db_session.scalar(select(Asset).where(Asset.ip == "10.10.0.1"))
    assert first_created is not None and first_created.owner == "批量"
    assert first_created.importance == "low"


def test_batch_subnet_ipv4_slash31_slash32_and_normalization(client, analyst_headers):
    r = _batch(client, analyst_headers, cidr="203.0.113.8/31", importance="low")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 2 and body["created_count"] == 2
    assert [a["ip"] for a in body["created"]] == ["203.0.113.8", "203.0.113.9"]
    # is_internal left to inference -> external exposure +5
    assert all(a["is_internal"] is False and a["risk_score"] == 5.0 for a in body["created"])

    r = _batch(client, analyst_headers, cidr="203.0.113.77/32", importance="low")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 1 and body["created_count"] == 1
    assert [a["ip"] for a in body["created"]] == ["203.0.113.77"]

    # host bits are masked to the network address; whitespace is tolerated
    r = _batch(client, analyst_headers, cidr="  192.168.10.7/30  ", importance="low")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["cidr"] == "192.168.10.4/30"
    assert [a["ip"] for a in body["created"]] == ["192.168.10.5", "192.168.10.6"]


def test_batch_subnet_ipv6_host_expansion(client, analyst_headers):
    r = _batch(client, analyst_headers, cidr="2001:db8:1::/126", importance="low")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 3 and body["created_count"] == 3
    # IPv6 has no broadcast: only the network (subnet-router anycast) address is excluded
    assert [a["ip"] for a in body["created"]] == ["2001:db8:1::1", "2001:db8:1::2", "2001:db8:1::3"]
    assert all(a["is_internal"] is False for a in body["created"])

    r = _batch(client, analyst_headers, cidr="2001:db8:2::/127")
    assert r.status_code == 201, r.text
    assert [a["ip"] for a in r.json()["created"]] == ["2001:db8:2::", "2001:db8:2::1"]

    r = _batch(client, analyst_headers, cidr="2001:db8:3::1/128")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 1 and body["created_count"] == 1
    assert [a["ip"] for a in body["created"]] == ["2001:db8:3::1"]

    # expanded / uppercase input is canonicalized before expansion
    r = _batch(client, analyst_headers, cidr="2001:0DB8:0004:0000:0000:0000:0000:0000/127")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["cidr"] == "2001:db8:4::/127"
    assert body["created_count"] == 2
    assert [a["ip"] for a in body["created"]] == ["2001:db8:4::", "2001:db8:4::1"]


def test_batch_subnet_validation_and_limit_reject_without_writes(client, analyst_headers, db_session):
    expected_fields = {
        "": "cidr",
        "   ": "cidr",
        "not-a-cidr": "cidr",
        "192.168.1.1": "cidr",
        "192.168.1.0/33": "cidr",
        "999.1.1.0/24": "cidr",
        "192.168.1.0/-1": "cidr",
        "192.168.1.0/abc": "cidr",
        "2001:db8::/129": "cidr",
    }
    for bad in expected_fields:
        r = _batch(client, analyst_headers, cidr=bad)
        assert r.status_code == 422, (bad, r.text)
        err = r.json()["error"]
        assert err["code"] == "VALIDATION_ERROR", (bad, err)
        assert any(isinstance(d, dict) and d.get("field") == "cidr" for d in err["details"]), (bad, err)

    # IPv4: 65534 hosts > 1024 -> explicit 422 with counts before any write
    r = _batch(client, analyst_headers, cidr="10.0.0.0/16")
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert err["code"] == "VALIDATION_ERROR"
    assert "1024" in err["message"] and "65534" in err["message"]
    field_error = next(d for d in err["details"] if d.get("field") == "cidr")
    assert field_error["max_hosts"] == 1024
    assert field_error["host_count"] == 65534
    assert "1024" in field_error["message"]

    # IPv6 /64 exceeds the cap as well
    r = _batch(client, analyst_headers, cidr="2001:db8::/64")
    assert r.status_code == 422, r.text
    assert "1024" in r.json()["error"]["message"]

    # the batch schema does not accept a single ip field
    r = _batch(client, analyst_headers, cidr="10.0.1.0/30", ip="10.0.1.1")
    assert r.status_code == 422, r.text
    assert any(d.get("field") == "ip" for d in r.json()["error"]["details"])

    db_session.expire_all()
    assert _asset_count(db_session) == 0


def test_batch_subnet_cap_is_driven_by_the_constant(client, analyst_headers, db_session, monkeypatch):
    monkeypatch.setattr(asset_service, "MAX_SUBNET_HOSTS", 5)
    r = _batch(client, analyst_headers, cidr="10.70.0.0/29")  # 6 hosts > cap 5
    assert r.status_code == 422, r.text
    err = r.json()["error"]
    assert "最大主机数 5" in err["message"]
    assert next(d for d in err["details"] if d.get("field") == "cidr")["max_hosts"] == 5
    assert _asset_count(db_session) == 0

    ok = _batch(client, analyst_headers, cidr="10.70.0.0/30")  # 2 hosts <= cap 5
    assert ok.status_code == 201, ok.text
    assert ok.json()["created_count"] == 2
    assert _asset_count(db_session) == 2


def test_batch_subnet_truncates_created_list_but_reports_full_count(client, analyst_headers, db_session):
    r = _batch(client, analyst_headers, cidr="172.20.0.0/24", importance="low")
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["host_count"] == 254
    assert body["created_count"] == 254
    assert body["skipped_existing"] == 0
    assert body["created_truncated"] is True
    assert len(body["created"]) == 100
    assert [a["ip"] for a in body["created"][:3]] == ["172.20.0.1", "172.20.0.2", "172.20.0.3"]
    assert body["created"][-1]["ip"] == "172.20.0.100"
    db_session.expire_all()
    assert _asset_count(db_session) == 254
    assert db_session.scalar(
        select(func.count()).select_from(Asset).where(Asset.ip.in_(["172.20.0.0", "172.20.0.255"]))
    ) == 0


def test_batch_subnet_rbac_and_single_audit_record(
    client, analyst_headers, viewer_headers, admin_headers, db_session
):
    payload = {"cidr": "192.168.5.0/30"}
    assert client.post(BATCH, json=payload).status_code == 401
    assert client.post(BATCH, json=payload, headers=viewer_headers).status_code == 403
    r = client.post(BATCH, json=payload, headers=analyst_headers)
    assert r.status_code == 201, r.text

    db_session.expire_all()
    logs = db_session.scalars(select(AuditLog).where(AuditLog.action == "asset.batch_subnet")).all()
    assert len(logs) == 1  # one audit record for the whole batch, not one per asset
    log = logs[0]
    assert log.resource_type == "asset"
    assert log.username == "t_analyst"
    assert log.outcome == "success"
    assert log.detail["cidr"] == "192.168.5.0/30"
    assert log.detail["host_count"] == 2
    assert log.detail["created_count"] == 2
    assert log.detail["skipped_existing"] == 0
    assert log.detail["created_ids"] == [a["id"] for a in r.json()["created"]]

    # admin is allowed by the role hierarchy as well
    r2 = client.post(BATCH, json={"cidr": "192.168.5.40/30"}, headers=admin_headers)
    assert r2.status_code == 201, r2.text


def test_batch_subnet_reuses_risk_scoring(client, analyst_headers, db_session):
    now = utcnow()
    db_session.add(
        Alert(
            alert_uid="batch-risk-alert-1",
            title="suspicious inbound",
            severity="high",
            status="new",
            alert_type="intrusion",
            source="ids",
            src_ip="203.0.113.5",
            first_seen=now,
            last_seen=now,
        )
    )
    db_session.commit()

    r = _batch(client, analyst_headers, cidr="203.0.113.0/29", importance="high", is_internal=True)
    assert r.status_code == 201, r.text
    body = r.json()
    by_ip = {a["ip"]: a for a in body["created"]}
    assert set(by_ip) == {
        "203.0.113.1",
        "203.0.113.2",
        "203.0.113.3",
        "203.0.113.4",
        "203.0.113.5",
        "203.0.113.6",
    }
    hit = by_ip["203.0.113.5"]
    assert hit["alert_count"] == 1
    assert hit["risk_score"] == 18.0  # alert high 15 + importance high 3
    assert hit["last_alert_at"] is not None
    for ip in ("203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4", "203.0.113.6"):
        assert by_ip[ip]["alert_count"] == 0
        assert by_ip[ip]["risk_score"] == 3.0
        assert by_ip[ip]["last_alert_at"] is None


def _select_insert_counts():
    import contextlib
    import inspect
    import threading

    state = {"select": 0, "insert": 0}
    buckets = {}
    request_keys = set()

    def _in_batch_subnet_request():
        # The engine is process-wide: identify the connection/thread slice
        # belonging to this request by its asset batch call stack. Background
        # work on other connections must not be charged to this measurement.
        frame = inspect.currentframe()
        try:
            while frame is not None:
                code = frame.f_code
                filename = code.co_filename.replace("\\", "/")
                if code.co_name == "batch_create_subnet" and filename.endswith(
                    "/app/domains/assets/service.py"
                ):
                    return True
                frame = frame.f_back
            return False
        finally:
            del frame

    def _before(conn, cursor, statement, parameters, context, executemany):
        key = (threading.get_ident(), id(conn))
        if _in_batch_subnet_request():
            request_keys.add(key)
        head = statement.lstrip().split(None, 1)[0].upper() if statement.strip() else ""
        if head == "SELECT":
            buckets.setdefault(key, {"select": 0, "insert": 0})["select"] += 1
        elif head == "INSERT":
            buckets.setdefault(key, {"select": 0, "insert": 0})["insert"] += 1

    @contextlib.contextmanager
    def _scope():
        event.listen(engine, "before_cursor_execute", _before)
        try:
            yield state
        finally:
            event.remove(engine, "before_cursor_execute", _before)
        assert len(request_keys) == 1, (
            "expected exactly one request-owned (thread, connection)",
            sorted(request_keys),
        )
        state.update(buckets[next(iter(request_keys))])
        assert state["select"] > 0 and state["insert"] > 0, (
            "request-owned SQL was not observed",
            state,
        )

    return _scope()


def test_batch_subnet_does_not_scale_queries_with_host_count(client, analyst_headers):
    with _select_insert_counts() as small_counts:
        small = _batch(client, analyst_headers, cidr="10.60.0.0/29")  # 6 hosts
    assert small.status_code == 201, small.text
    assert small.json()["created_count"] == 6
    with _select_insert_counts() as large_counts:
        large = _batch(client, analyst_headers, cidr="10.61.0.0/24")  # 254 hosts
    assert large.status_code == 201, large.text
    assert large.json()["created_count"] == 254
    # Query counts stay flat: no per-asset SELECT loop (risk, existing lookups, serialization)
    assert large_counts["select"] == small_counts["select"], (small_counts, large_counts)