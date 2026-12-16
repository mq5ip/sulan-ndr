"""WebSocket authentication, subscription filtering and event delivery."""
from __future__ import annotations

import pytest
from fastapi import WebSocketDisconnect

from app.core.events import event_bus
from tests.conftest import recv_json, wait_until


def _ws_url(client, token: str) -> str:
    """Issue a single-use ws ticket (T30 F-08) and build the connect URL."""
    r = client.post("/api/v1/auth/ws-ticket", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 201, r.text
    ticket = r.json()["ticket"]
    return f"/api/v1/ws?ticket={ticket}"


def test_ws_rejects_missing_or_bad_token(client, viewer_token):
    # No credentials at all.
    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect("/api/v1/ws") as ws:
            ws.receive_json()
    assert excinfo.value.code == 4401

    # Garbage ticket.
    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect("/api/v1/ws?ticket=not-a-ticket") as ws:
            ws.receive_json()
    assert excinfo.value.code == 4401

    # T30 F-08: the legacy ?token=<access_token> query parameter is no longer accepted.
    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect(f"/api/v1/ws?token={viewer_token}") as ws:
            ws.receive_json()
    assert excinfo.value.code == 4401

    # A ticket is single-use: replaying a consumed ticket is rejected.
    url = _ws_url(client, viewer_token)
    with client.websocket_connect(url) as ws:
        ws.send_json({"action": "ping"})
        assert recv_json(ws)["type"] == "pong"
    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect(url) as ws:
            ws.receive_json()
    assert excinfo.value.code == 4401


def test_ws_ping_pong_subscribe_and_unsubscribe(client, viewer_token):
    with client.websocket_connect(_ws_url(client, viewer_token)) as ws:
        ws.send_json({"action": "ping"})
        pong = recv_json(ws)
        assert pong["type"] == "pong"
        assert pong["timestamp"].endswith("Z")

        # Unknown topics are ignored; the receipt lists only valid topics.
        ws.send_json({"action": "subscribe", "topics": ["alerts", "logs", "nope"]})
        ack = recv_json(ws)
        assert ack["type"] == "subscribed"
        assert set(ack["topics"]) == {"alerts", "logs"}

        # Malformed subscribe frames produce an error frame, connection stays usable.
        ws.send_json({"action": "subscribe", "topics": "alerts"})
        err = recv_json(ws)
        assert err["type"] == "error"
        assert err["code"] == "BAD_REQUEST"

        ws.send_json({"action": "unsubscribe", "topics": ["logs"]})
        ack = recv_json(ws)
        assert ack["type"] == "subscribed"
        assert ack["topics"] == ["alerts"]

        # Invalid JSON frames produce an error frame.
        ws.send_text("not json")
        err = recv_json(ws)
        assert err["type"] == "error"
        assert err["code"] == "BAD_REQUEST"

        ws.send_json({"action": "subscribe", "topics": ["alerts", "logs"]})
        recv_json(ws)


def test_ws_receives_published_events_for_subscribed_topics_only(client, viewer_token):
    with client.websocket_connect(_ws_url(client, viewer_token)) as ws:
        ws.send_json({"action": "subscribe", "topics": ["alerts", "logs"]})
        ack = recv_json(ws)
        assert set(ack["topics"]) == {"alerts", "logs"}

        event_bus.publish("alert.created", {"id": 101, "alert_uid": "AL-TEST", "severity": "high", "title": "test alert"})
        frame = recv_json(ws)
        assert frame["type"] == "alert.created"
        assert frame["topic"] == "alerts"
        assert frame["event_id"].startswith("evt_")
        assert frame["timestamp"].endswith("Z")
        assert frame["data"]["alert_uid"] == "AL-TEST"

        # Not subscribed to capture: the capture event must be filtered out and
        # the next frame is the log event published after it.
        event_bus.publish("capture.status", {"task_id": 1, "status": "running"})
        event_bus.publish("log.source.status", {"source_id": 2, "status": "running"})
        frame = recv_json(ws)
        assert frame["type"] == "log.source.status"
        assert frame["topic"] == "logs"
        assert frame["data"]["source_id"] == 2

        # After unsubscribing from logs, log events are filtered.
        ws.send_json({"action": "unsubscribe", "topics": ["logs"]})
        recv_json(ws)
        event_bus.publish("log.source.status", {"source_id": 3})
        event_bus.publish("alert.updated", {"id": 102, "status": "acknowledged"})
        frame = recv_json(ws)
        assert frame["type"] == "alert.updated"
        assert frame["topic"] == "alerts"


def test_ws_connection_count(client, viewer_token):
    from app.core.ws import ws_manager

    base = ws_manager.connection_count
    with client.websocket_connect(_ws_url(client, viewer_token)) as ws:
        ws.send_json({"action": "ping"})
        recv_json(ws)
        assert wait_until(lambda: ws_manager.connection_count == base + 1)
    assert wait_until(lambda: ws_manager.connection_count == base)
