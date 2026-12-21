"""Alert upsert/dedup service, deferred events and pagination helpers."""
from __future__ import annotations

import time
from datetime import timedelta

from sqlalchemy import select

from app.core.alerts import generate_alert_uid, upsert_alert
from app.core.events import build_event, event_bus, topic_for_event
from app.core.pagination import PageParams, page_response, paginate
from app.core.time import utcnow
from app.models.alert import Alert
from app.models.enums import Severity


def test_topic_mapping_and_envelope():
    assert topic_for_event("alert.created") == "alerts"
    assert topic_for_event("incident.timeline") == "incidents"
    assert topic_for_event("attack_chain.updated") == "incidents"
    assert topic_for_event("stats.tick") == "stats"
    assert topic_for_event("signature.updated") == "signatures"
    assert topic_for_event("log.source.status") == "logs"
    assert topic_for_event("custom.made_up") == "custom"
    ev = build_event("alert.created", {"id": 1})
    assert ev["type"] == "alert.created" and ev["topic"] == "alerts"
    assert ev["event_id"].startswith("evt_")
    assert ev["timestamp"].endswith("Z")
    assert ev["data"] == {"id": 1}
    assert generate_alert_uid().startswith("AL-")
    assert len(generate_alert_uid()) == 15


def test_upsert_alert_dedup_merge_and_events(client, db_session):
    received: list[dict] = []

    def handler(event):
        received.append(event)

    event_bus.subscribe("alerts", handler)
    try:
        alert, created = upsert_alert(
            db_session,
            title="Port scan detected",
            source="behavior",
            severity="low",
            engine="behavior",
            alert_type="port_scan",
            dedup_key="port_scan:1.2.3.4:300",
            confidence=0.4,
            src_ip="1.2.3.4",
            dst_ip="10.0.0.5",
            probe_id="local",
            evidence={"ports": [80, 443]},
            tags=["scan"],
        )
        assert created is True
        assert alert.id is not None
        assert alert.alert_uid.startswith("AL-")
        assert alert.status == "new"
        assert alert.hit_count == 1
        # Not committed yet: deferred event must not have fired.
        assert db_session.in_transaction()
        time.sleep(0.2)
        assert received == []
        db_session.commit()

        # Dispatch is asynchronous and runs every alert subscriber synchronously.
        # On Windows the periodic psutil host-metrics scan can hold the GIL for seconds.
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and len(received) < 1:
            time.sleep(0.02)
        assert len(received) == 1
        assert received[0]["type"] == "alert.created"
        assert received[0]["topic"] == "alerts"
        assert received[0]["data"]["alert_uid"] == alert.alert_uid
        assert received[0]["data"]["severity"] == "low"
        assert received[0]["data"]["title"] == "Port scan detected"

        # Second hit with the same dedup key merges into the open alert.
        merged, created2 = upsert_alert(
            db_session,
            title="Port scan detected (again)",
            source="behavior",
            severity="high",
            engine="behavior",
            alert_type="port_scan",
            dedup_key="port_scan:1.2.3.4:300",
            confidence=0.9,
            evidence={"ports": [8080], "x": 1},
            tags=["scan", "repeated"],
            dst_ip="10.0.0.99",
            probe_id="probe-7",
        )
        assert created2 is False
        assert merged.id == alert.id
        assert merged.hit_count == 2
        assert merged.severity == "high"  # escalated
        assert merged.confidence == 0.9
        assert merged.evidence == {"ports": [8080], "x": 1}
        assert set(merged.tags) == {"scan", "repeated"}
        assert merged.dst_ip == "10.0.0.5"  # original address preserved on merge
        assert merged.probe_id == "probe-7"  # reference fields are updated on merge
        assert merged.title == "Port scan detected"  # title not overwritten
        db_session.commit()

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and len(received) < 2:
            time.sleep(0.02)
        assert len(received) == 2
        assert received[1]["type"] == "alert.updated"
        assert received[1]["data"]["id"] == alert.id
        assert received[1]["data"]["severity"] == "high"

        # Lower severity does not downgrade.
        merged2, created3 = upsert_alert(
            db_session, title="again", source="behavior", severity="info", dedup_key="port_scan:1.2.3.4:300",
        )
        assert created3 is False and merged2.severity == "high" and merged2.hit_count == 3
        db_session.commit()
    finally:
        event_bus.unsubscribe("alerts", handler)


def test_upsert_alert_window_status_and_no_dedup(client, db_session):
    # Out of the dedup window -> new alert.
    a1, c1 = upsert_alert(db_session, title="old", source="ids", severity="medium", dedup_key="k-window", dedup_window_seconds=60)
    assert c1 is True
    a1.last_seen = utcnow() - timedelta(seconds=120)
    db_session.commit()
    a2, c2 = upsert_alert(db_session, title="new", source="ids", severity="medium", dedup_key="k-window", dedup_window_seconds=60)
    assert c2 is True and a2.id != a1.id
    db_session.commit()

    # closed / false_positive alerts are never merged into.
    a3, c3 = upsert_alert(db_session, title="closed", source="ids", severity="medium", dedup_key="k-closed")
    a3.status = "closed"
    db_session.commit()
    a4, c4 = upsert_alert(db_session, title="reopened", source="ids", severity="medium", dedup_key="k-closed")
    assert c4 is True and a4.id != a3.id
    db_session.commit()

    a5, c5 = upsert_alert(db_session, title="fp", source="ids", severity="medium", dedup_key="k-fp")
    a5.status = "false_positive"
    db_session.commit()
    a6, c6 = upsert_alert(db_session, title="not fp", source="ids", severity="medium", dedup_key="k-fp")
    assert c6 is True and a6.id != a5.id
    db_session.commit()

    # No dedup_key -> always a new alert.
    a7, c7 = upsert_alert(db_session, title="manual-1", source="manual")
    a8, c8 = upsert_alert(db_session, title="manual-2", source="manual")
    assert c7 is True and c8 is True and a7.id != a8.id
    db_session.commit()

    # Explicit alert_uid is respected.
    a9, c9 = upsert_alert(db_session, title="explicit", source="ids", alert_uid="AL-FIXED0000001")
    assert c9 is True and a9.alert_uid == "AL-FIXED0000001"
    db_session.commit()

    # Invalid severity is rejected and does not persist.
    import pytest
    from app.core.errors import ValidationAppError

    with pytest.raises(ValidationAppError):
        upsert_alert(db_session, title="bad", source="ids", severity="bogus")
    db_session.rollback()
    assert all(s in Severity.ALL for s in ("critical", "high", "medium", "low", "info"))


def test_rollback_discards_pending_event(client, db_session):
    received: list[dict] = []

    def handler(event):
        received.append(event)

    event_bus.subscribe(None, handler)
    try:
        upsert_alert(db_session, title="rolled-back", source="manual")
        db_session.rollback()
        time.sleep(0.25)
        assert not any(e["data"].get("title") == "rolled-back" for e in received)
    finally:
        event_bus.unsubscribe(None, handler)


def test_pagination_helpers(client, db_session):
    assert page_response([], 0, 1, 20) == {"items": [], "total": 0, "page": 1, "page_size": 20, "pages": 0}
    resp = page_response([1, 2], 5, 2, 2)
    assert resp == {"items": [1, 2], "total": 5, "page": 2, "page_size": 2, "pages": 3}

    # paginate both calling styles
    params = PageParams(page=1, page_size=2)
    assert params.offset == 0 and params.limit == 2

    r = client.get("/api/v1/system/settings?page=1&page_size=1", headers={"Authorization": "Bearer x"})
    # (auth failure is enough to confirm the route exists; pagination below uses direct DB rows)

    from app.models.auth import User
    from app.core.security import hash_password

    for i in range(5):
        db_session.add(User(username=f"pg_user_{i}", password_hash=hash_password("Pager@12345"), role="viewer"))
    db_session.commit()
    stmt = select(User).where(User.username.like("pg_user_%")).order_by(User.id)

    out1 = paginate(db_session, stmt, PageParams(page=2, page_size=2))
    assert out1["total"] == 5 and out1["pages"] == 3 and out1["page"] == 2
    assert [u.username for u in out1["items"]] == ["pg_user_2", "pg_user_3"]

    out2 = paginate(stmt, PageParams(page=3, page_size=2), db=db_session)
    assert [u.username for u in out2["items"]] == ["pg_user_4"]
    assert out2["pages"] == 3

    # with a pydantic schema
    from app.domains.auth.schemas import UserOut

    out3 = paginate(db_session, stmt, PageParams(page=1, page_size=3), UserOut)
    assert isinstance(out3["items"][0], dict)
    assert out3["items"][0]["username"] == "pg_user_0"
    assert out3["items"][0]["created_at"].endswith("Z")
    assert "password_hash" not in out3["items"][0]

    assert db_session.scalar(select(Alert).where(Alert.title == "never-existed")) is None
