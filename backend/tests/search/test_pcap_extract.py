"""PCAP extraction from flows / alerts / incidents / time windows, with BPF, limits, errors and RBAC."""
from __future__ import annotations

from datetime import timedelta

from app.core import to_iso, utcnow
from app.domains.capture import pcap_io, storage
from app.domains.capture.analyzer import analyze_raw_packets
from app.domains.capture.demo_pcap import generate_demo_pcap_bytes
from app.domains.search import extract as extract_mod
from app.models.alert import Alert
from app.models.auth import AuditLog
from app.models.incident import Incident
from app.models.traffic import Flow, PcapFile

API = "/api/v1/search/pcap/extract"


def _setup_capture(db):
    data = generate_demo_pcap_bytes()
    raw = pcap_io.read_pcap_bytes(data)
    rel, sha, size = storage.store_pcap_slice(data, label="demo")
    analysis = analyze_raw_packets(raw)
    pf = PcapFile(
        filename="demo.pcap", storage_path=rel, size_bytes=size, sha256=sha,
        packet_count=len(raw), start_time=min(p.ts for p in raw), end_time=max(p.ts for p in raw),
        source="upload", link_type=raw[0].link_type, interface="eth0",
    )
    db.add(pf)
    db.commit()
    db.refresh(pf)
    flows = []
    for fr in analysis.flows:
        row = Flow(
            flow_key=fr.flow_key, src_ip=fr.src_ip, src_port=fr.src_port, dst_ip=fr.dst_ip,
            dst_port=fr.dst_port, protocol=fr.protocol, app_protocol=fr.app_protocol,
            direction=fr.direction, start_time=fr.start_time, end_time=fr.end_time,
            duration_ms=fr.duration_ms, packets_fwd=fr.packets_fwd, packets_rev=fr.packets_rev,
            bytes_fwd=fr.bytes_fwd, bytes_rev=fr.bytes_rev, packets_total=fr.packets_total,
            bytes_total=fr.bytes_total, tcp_state=fr.tcp_state, risk_score=fr.risk_score,
            http=fr.http, meta=fr.meta, pcap_file_id=pf.id,
        )
        db.add(row)
        flows.append(row)
    db.commit()
    for row in flows:
        db.refresh(row)
    return {"data": data, "raw": raw, "pf": pf, "analysis": analysis, "flows": flows}


def _pick(flows, app, n=0):
    matches = [f for f in flows if f.app_protocol == app]
    assert matches, f"demo pcap has no {app} flow"
    return matches[n]


def test_flow_extract_and_download(client, db_session, analyst_headers, viewer_headers):
    cap = _setup_capture(db_session)
    flow = _pick(cap["flows"], "TLS")
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id, "name": "web attack!"},
                    headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    pcap_file = body["pcap_file"]
    assert pcap_file["id"] > 0
    assert pcap_file["filename"].startswith(f"flow_{flow.id}_web_attack_")
    assert pcap_file["filename"].endswith(".pcap")
    assert pcap_file["packet_count"] > 0
    assert pcap_file["packet_count"] <= flow.packets_total
    assert pcap_file["size_bytes"] > 24 and len(pcap_file["sha256"]) == 64
    assert pcap_file["start_time"].endswith("Z") and pcap_file["end_time"].endswith("Z")
    assert body["download_url"] == f"/api/v1/capture/pcaps/{pcap_file['id']}/download"
    assert body["notice"] is None
    # persisted record
    db_session.expire_all()
    row = db_session.get(PcapFile, pcap_file["id"])
    assert row is not None
    assert row.source == "slice"
    assert row.related_flow_id == flow.id
    assert row.related_alert_id is None and row.related_incident_id is None
    assert row.storage_path.startswith("pcap/slices/")
    assert row.description.startswith("Extracted by t_analyst at ")
    assert row.description.endswith(" mode=flow")
    assert row.created_by is not None
    assert row.sha256 == pcap_file["sha256"] and row.size_bytes == pcap_file["size_bytes"]
    # download link works for viewer and serves a valid pcap of the same packets
    r = client.get(body["download_url"], headers=viewer_headers)
    assert r.status_code == 200, r.text
    assert len(r.content) == pcap_file["size_bytes"]
    reparsed = pcap_io.read_pcap_bytes(r.content)
    assert len(reparsed) == pcap_file["packet_count"]
    assert r.content[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a")
    # audit
    db_session.expire_all()
    audits = db_session.query(AuditLog).filter(AuditLog.action == "search.pcap.extract").all()
    assert len(audits) == 1
    assert audits[0].resource_type == "pcap_file" and audits[0].resource_id == str(pcap_file["id"])


def test_flow_bpf_and_limits(client, db_session, analyst_headers):
    cap = _setup_capture(db_session)
    flow = _pick(cap["flows"], "HTTP")
    # BPF that matches TCP: same packets as the flow itself
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id, "bpf_filter": "tcp"},
                    headers=analyst_headers)
    assert r.status_code == 201, r.text
    base = client.post(API, json={"mode": "flow", "ref_id": flow.id}, headers=analyst_headers)
    assert base.status_code == 201
    assert r.json()["pcap_file"]["packet_count"] <= base.json()["pcap_file"]["packet_count"]
    # BPF that matches nothing -> 409 no_matching_packets
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id, "bpf_filter": "udp"},
                    headers=analyst_headers)
    assert r.status_code == 409
    err = r.json()["error"]
    assert err["code"] == "PCAP_UNAVAILABLE"
    assert err["details"]["reason"] == "no_matching_packets"
    # invalid BPF -> 422
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id, "bpf_filter": "tcp port"},
                    headers=analyst_headers)
    assert r.status_code == 422
    assert r.json()["error"]["details"]["reason"] == "invalid_bpf"
    # max_packets truncation -> 201 + notice + exact cap
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id, "max_packets": 2},
                    headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    assert body["pcap_file"]["packet_count"] == 2
    assert body["notice"] and "max_packets=2" in body["notice"]
    # max_packets out of range -> 422
    assert client.post(API, json={"mode": "flow", "ref_id": flow.id, "max_packets": 1000001},
                       headers=analyst_headers).status_code == 422
    assert client.post(API, json={"mode": "flow", "ref_id": flow.id, "max_packets": 0},
                       headers=analyst_headers).status_code == 422
    # missing flow -> 404
    assert client.post(API, json={"mode": "flow", "ref_id": 999999},
                       headers=analyst_headers).status_code == 404
    # RBAC: viewer cannot extract, unauthenticated rejected
    assert client.post(API, json={"mode": "flow", "ref_id": flow.id},
                       headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_alert_extract(client, db_session, analyst_headers, viewer_headers):
    cap = _setup_capture(db_session)
    flow = _pick(cap["flows"], "DNS")
    alert = Alert(
        alert_uid="uid-extract-alert", title="suspicious dns", severity="high", status="new",
        flow_id=flow.id, src_ip=flow.src_ip, src_port=flow.src_port, dst_ip=flow.dst_ip,
        dst_port=flow.dst_port, protocol=flow.protocol, app_protocol=flow.app_protocol,
        first_seen=flow.start_time - timedelta(seconds=2),
        last_seen=flow.end_time + timedelta(seconds=2),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)
    r = client.post(API, json={"mode": "alert", "ref_id": alert.id}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    pf = body["pcap_file"]
    assert pf["filename"].startswith(f"alert_{alert.id}_") and pf["filename"].endswith(".pcap")
    assert pf["packet_count"] > 0
    db_session.expire_all()
    row = db_session.get(PcapFile, pf["id"])
    assert row.related_alert_id == alert.id
    assert row.related_flow_id == flow.id
    assert row.source == "slice"
    assert row.description.endswith(" mode=alert")
    # download works
    r = client.get(body["download_url"], headers=viewer_headers)
    assert r.status_code == 200 and len(r.content) == pf["size_bytes"]
    # missing alert -> 404
    assert client.post(API, json={"mode": "alert", "ref_id": 999999},
                       headers=analyst_headers).status_code == 404
    # alert with no flow, no endpoints, no pcap -> 409 no_pcap_source
    orphan = Alert(alert_uid="uid-orphan-alert", title="orphan", severity="low", status="new",
                   first_seen=utcnow() - timedelta(days=30), last_seen=utcnow() - timedelta(days=30))
    db_session.add(orphan)
    db_session.commit()
    db_session.refresh(orphan)
    r = client.post(API, json={"mode": "alert", "ref_id": orphan.id}, headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] in ("no_pcap_source", "no_matching_packets")


def test_incident_extract(client, db_session, analyst_headers):
    cap = _setup_capture(db_session)
    flow1 = _pick(cap["flows"], "SMB") if any(f.app_protocol == "SMB" for f in cap["flows"]) else cap["flows"][0]
    flow2 = _pick(cap["flows"], "TLS")
    start = min(flow1.start_time, flow2.start_time) - timedelta(seconds=1)
    end = max(flow1.end_time, flow2.end_time) + timedelta(seconds=1)
    incident = Incident(
        incident_uid="INC-2026-0001", title="multi stage attack", severity="critical",
        status="open", src_ip=flow1.src_ip, dst_ip=flow1.dst_ip, alert_count=2,
        first_seen=start, last_seen=end,
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)
    for idx, fl in enumerate((flow1, flow2)):
        db_session.add(Alert(
            alert_uid=f"uid-inc-{idx}", title=f"incident alert {idx}", severity="high",
            status="new", incident_id=incident.id, flow_id=fl.id, src_ip=fl.src_ip,
            dst_ip=fl.dst_ip, first_seen=fl.start_time, last_seen=fl.end_time,
        ))
    db_session.commit()
    r = client.post(API, json={"mode": "incident", "ref_id": incident.id}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    pf = body["pcap_file"]
    assert pf["filename"] == "incident_INC-2026-0001.pcap"
    assert pf["packet_count"] > 0
    db_session.expire_all()
    row = db_session.get(PcapFile, pf["id"])
    assert row.related_incident_id == incident.id
    assert row.source == "slice"
    assert row.description.endswith(" mode=incident")
    # named incident keeps the timestamp suffix
    r = client.post(API, json={"mode": "incident", "ref_id": incident.id, "name": "stage2"},
                    headers=analyst_headers)
    assert r.status_code == 201
    name = r.json()["pcap_file"]["filename"]
    assert name.startswith("incident_INC-2026-0001_stage2_") and name.endswith(".pcap")
    # incident with bpfs
    r = client.post(API, json={"mode": "incident", "ref_id": incident.id, "bpf_filter": "udp"},
                    headers=analyst_headers)
    assert r.status_code == 201
    assert r.json()["pcap_file"]["packet_count"] >= 1
    # nonexistent incident -> 404
    assert client.post(API, json={"mode": "incident", "ref_id": 999999},
                       headers=analyst_headers).status_code == 404


def test_window_extract(client, db_session, analyst_headers, analyst_token):
    cap = _setup_capture(db_session)
    pf = cap["pf"]
    start = pf.start_time - timedelta(seconds=1)
    end = pf.end_time + timedelta(seconds=1)
    r = client.post(API, json={"mode": "window", "start": to_iso(start), "end": to_iso(end)},
                    headers=analyst_headers)
    assert r.status_code == 201, r.text
    body = r.json()
    out = body["pcap_file"]
    assert out["filename"].startswith("window_") and out["filename"].endswith(".pcap")
    assert out["packet_count"] == len(cap["raw"])
    assert out["sha256"]
    # named + BPF
    r = client.post(API, json={"mode": "window", "start": to_iso(start), "end": to_iso(end),
                               "bpf_filter": "udp", "name": "udp only"}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    udp = r.json()["pcap_file"]
    assert udp["filename"].startswith("window_udp_only_")
    assert 0 < udp["packet_count"] < len(cap["raw"])
    # narrow window still inside the pcap returns packets
    mid = pf.start_time + (pf.end_time - pf.start_time) / 2
    r = client.post(API, json={"mode": "window", "start": to_iso(mid - timedelta(milliseconds=5)),
                               "end": to_iso(mid + timedelta(milliseconds=5))}, headers=analyst_headers)
    assert r.status_code == 201, r.text
    assert r.json()["pcap_file"]["packet_count"] >= 1
    # window ending exactly at pcap start: no overlapping pcap -> 409 no_pcap_source
    r = client.post(API, json={"mode": "window", "start": to_iso(pf.start_time - timedelta(seconds=1)),
                               "end": to_iso(pf.start_time)}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "no_pcap_source"
    # window with valid pcap but a BPF that matches no packet -> 409 no_matching_packets
    r = client.post(API, json={"mode": "window", "start": to_iso(pf.start_time - timedelta(seconds=1)),
                               "end": to_iso(pf.end_time + timedelta(seconds=1)),
                               "bpf_filter": "tcp port 1"}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "no_matching_packets"
    # window far in the past: no overlapping pcap -> 409 no_pcap_source
    old = utcnow() - timedelta(days=400)
    r = client.post(API, json={"mode": "window", "start": to_iso(old), "end": to_iso(old + timedelta(hours=1))},
                    headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "no_pcap_source"
    # missing start/end -> 422
    assert client.post(API, json={"mode": "window", "start": to_iso(start)},
                       headers=analyst_headers).status_code == 422
    assert client.post(API, json={"mode": "window"}, headers=analyst_headers).status_code == 422
    # start >= end -> 422
    r = client.post(API, json={"mode": "window", "start": to_iso(end), "end": to_iso(start)},
                    headers=analyst_headers)
    assert r.status_code == 422
    # invalid time format -> 422
    r = client.post(API, json={"mode": "window", "start": "not-a-time", "end": to_iso(end)},
                    headers=analyst_headers)
    assert r.status_code == 422
    # invalid BPF -> 422 without creating a file
    r = client.post(API, json={"mode": "window", "start": to_iso(start), "end": to_iso(end),
                               "bpf_filter": "((("}, headers=analyst_headers)
    assert r.status_code == 422


def test_rbac_and_root_cause_errors(client, db_session, analyst_headers, viewer_headers, monkeypatch):
    cap = _setup_capture(db_session)
    flow = _pick(cap["flows"], "TLS")
    # RBAC
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id}, headers=viewer_headers)
    assert r.status_code == 403
    assert client.post(API, json={"mode": "flow", "ref_id": flow.id}).status_code == 401
    # flow with no source pcap anywhere -> no_pcap_source
    now = utcnow()
    lonely = Flow(
        flow_key="NOPE:1.1.1.1:1234-2.2.2.2:80", src_ip="1.1.1.1", src_port=1234,
        dst_ip="2.2.2.2", dst_port=80, protocol="TCP", app_protocol="HTTP",
        start_time=now - timedelta(days=30), end_time=now - timedelta(days=30) + timedelta(seconds=1),
    )
    db_session.add(lonely)
    # flow pointing at a pcap that contains none of its packets -> no_matching_packets
    ghost = Flow(
        flow_key="NOPE:1.1.1.1:1234-2.2.2.2:80", src_ip="1.1.1.1", src_port=1234,
        dst_ip="2.2.2.2", dst_port=80, protocol="TCP", app_protocol="HTTP",
        start_time=cap["pf"].start_time, end_time=cap["pf"].end_time,
        pcap_file_id=cap["pf"].id,
    )
    db_session.add(ghost)
    # unreadable pcap (missing on disk)
    broken = PcapFile(
        filename="broken.pcap", storage_path="pcap/missing/broken.pcap", size_bytes=64,
        sha256="0" * 64, packet_count=1, start_time=now + timedelta(days=40),
        end_time=now + timedelta(days=40) + timedelta(seconds=1), source="upload", link_type=1,
    )
    db_session.add(broken)
    db_session.commit()
    db_session.refresh(lonely)
    db_session.refresh(ghost)
    db_session.refresh(broken)
    r = client.post(API, json={"mode": "flow", "ref_id": lonely.id}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "no_pcap_source"
    r = client.post(API, json={"mode": "flow", "ref_id": ghost.id}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "no_matching_packets"
    # window overlapping only the unreadable pcap -> pcap_tool_unavailable
    r = client.post(API, json={"mode": "window", "start": to_iso(broken.start_time - timedelta(seconds=1)),
                               "end": to_iso(broken.end_time + timedelta(seconds=1))},
                    headers=analyst_headers)
    assert r.status_code == 409
    assert r.json()["error"]["details"]["reason"] == "pcap_tool_unavailable"
    # extract_timeout via an always-expired deadline
    class _Expired:
        def __init__(self, seconds: float = 0):
            pass

        def expired(self) -> bool:
            return True

        def check(self) -> None:
            raise extract_mod._pcap_unavailable("extract_timeout", "expired for test")

    monkeypatch.setattr(extract_mod, "_Deadline", _Expired)
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "extract_timeout"
    monkeypatch.undo()
    # extract_too_large via a tiny byte cap
    monkeypatch.setattr(extract_mod, "MAX_EXTRACT_BYTES", 10)
    r = client.post(API, json={"mode": "flow", "ref_id": flow.id}, headers=analyst_headers)
    assert r.status_code == 409 and r.json()["error"]["details"]["reason"] == "extract_too_large"
