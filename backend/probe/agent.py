"""Probe agent: local capture -> persistent queue -> center upload with retry.

The agent reuses the NDR capture engine (app.domains.capture) for traffic
generation / pcap parsing and analysis, stores record batches in a local SQLite
queue and ships them to the center's /api/v1/probe endpoints. When the center is
unreachable the agent keeps capturing/queueing and retries with exponential
backoff + jitter; queued batches are removed only after the center acknowledges.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from .client import ProbeClient, ProbeHTTPError, normalize_center_url
from .queue import LocalQueue

_FALLBACK_VERSION = "0.1.0"
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?$")


def _read_probe_version(version_file: Path) -> str:
    """Resolve the release version shipped beside the installed probe package.

    The installer copies the release VERSION to ``stage/app/VERSION``; in a source
    checkout it lives at ``src/VERSION``.  Keep the old fallback only for a
    missing or malformed file (for example a hand-copied development snippet).
    """
    try:
        value = version_file.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        return _FALLBACK_VERSION
    if len(value) > 32 or not _VERSION_RE.fullmatch(value):
        return _FALLBACK_VERSION
    return value


VERSION = _read_probe_version(Path(__file__).resolve().parents[2] / "VERSION")

DEFAULT_CONFIG: dict[str, Any] = {
    "capture_interface": "",
    "bpf_filter": "",
    "sampling_rate": 1.0,
    "batch_max_mb": 50,
    "pcap_max_mb": 200,
    "queue_max_mb": 512,
    "heartbeat_interval_seconds": 30.0,
    "offline_timeout_seconds": 90.0,
    "upload_interval_seconds": 5.0,
    "retry_base_seconds": 1.0,
    "retry_max_seconds": 60.0,
    "capture_interval_seconds": 10.0,
    "pcap_upload": True,
}

_CONFIG_KEYS = tuple(DEFAULT_CONFIG.keys())

# Keys accepted at the top level or inside the nested "config" object.
_TOP_KEYS = ("capture_interface", "bpf_filter", "sampling_rate", "batch_max_mb", "pcap_max_mb",
             "queue_max_mb", "heartbeat_interval_seconds")


def _release_edition() -> bool:
    """Release probes must never synthesise demo traffic (NDR_EDITION=release)."""
    return os.environ.get("NDR_EDITION", "").strip().lower() == "release"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(tzinfo=None).isoformat(timespec="milliseconds") + "Z"


def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, data: Any, *, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    if private:
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, path)


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _system_telemetry() -> dict[str, float]:
    out: dict[str, float] = {}
    try:
        import psutil  # type: ignore

        out["cpu_usage"] = round(float(psutil.cpu_percent(interval=None)), 2)
        out["memory_usage"] = round(float(psutil.virtual_memory().percent), 2)
        out["disk_usage"] = round(float(psutil.disk_usage("/").percent), 2)
    except Exception:  # noqa: BLE001 - telemetry is best effort
        pass
    return out


class ProbeAgent:
    def __init__(
        self,
        data_dir: str | Path,
        center_url: str | None = None,
        *,
        node_id: str | None = None,
        node_secret: str | None = None,
        transport: Any = None,
        demo: bool = True,
        pcap_path: str | Path | None = None,
        pcap_upload: bool | None = None,
        use_gzip: bool = True,
        config_overrides: dict[str, Any] | None = None,
        clock: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
        log: Callable[[str], None] | None = None,
        client: ProbeClient | None = None,
    ):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._node_file = self.data_dir / "node.json"
        self._config_file = self.data_dir / "config.json"
        self._clock = clock or time.time
        self._sleep = sleep or time.sleep
        self._log_fn = log
        self.demo = False if _release_edition() else bool(demo)
        self.pcap_path = Path(pcap_path) if pcap_path else None
        self.use_gzip = bool(use_gzip)
        self.transport = transport
        self.config_overrides = dict(config_overrides or {})

        node = _read_json(self._node_file) or {}
        self.node_id = node_id or node.get("node_id")
        self.node_secret = node_secret or node.get("node_secret")
        self.center_url = normalize_center_url(center_url or node.get("center_url") or "")
        self.node_name = node.get("name") or self.node_id
        self.group_name = node.get("group_name")

        self.config: dict[str, Any] = dict(DEFAULT_CONFIG)
        saved = _read_json(self._config_file) or {}
        if isinstance(saved.get("config"), dict):
            self._apply_config_dict(saved["config"])
        self.applied_config_version = int(saved.get("config_version") or 0)
        self.server_config_version = self.applied_config_version
        if pcap_upload is not None:
            self.config["pcap_upload"] = bool(pcap_upload)
        self._apply_config_dict(self.config_overrides)

        self.client = client or ProbeClient(
            self.center_url, probe_id=self.node_id, probe_secret=self.node_secret, transport=transport
        )
        if client is not None and self.node_id and self.node_secret:
            self.client.set_credentials(self.node_id, self.node_secret)

        queue_mb = float(self.config.get("queue_max_mb") or 512)
        self.queue = LocalQueue(
            self.data_dir / "queue.db",
            max_bytes=int(queue_mb * 1024 * 1024),
            id_prefix=(self.node_id or "probe")[:20],
        )

        self.last_error: str | None = None
        self.clock_offset_ms: int = 0
        self.capturing = True
        self.offline_until: float | None = None
        self._start = self._clock()
        self.capture_packets = 0
        self.capture_bytes = 0
        self._next_capture_at = 0.0
        self._next_heartbeat_at = 0.0
        self._next_upload_at = 0.0
        self._next_cmd_at = 0.0

    # ------------------------------------------------------------------ utils
    def log(self, message: str) -> None:
        if self._log_fn:
            self._log_fn(f"[probe {self.node_id or '?'}] {message}")

    def _apply_config_dict(self, cfg: dict[str, Any]) -> None:
        for key in _CONFIG_KEYS:
            if key in cfg and cfg[key] is not None:
                default = DEFAULT_CONFIG[key]
                value = cfg[key]
                try:
                    if isinstance(default, bool):
                        value = bool(value)
                    elif isinstance(default, int) and not isinstance(default, bool):
                        value = int(value)
                    elif isinstance(default, float):
                        value = float(value)
                except (TypeError, ValueError):
                    continue
                self.config[key] = value
        # Guard rails
        self.config["sampling_rate"] = min(1.0, max(0.01, float(self.config.get("sampling_rate") or 1.0)))
        for key, lo, hi in (("heartbeat_interval_seconds", 1.0, 3600.0), ("capture_interval_seconds", 0.2, 3600.0),
                            ("upload_interval_seconds", 0.05, 3600.0), ("retry_base_seconds", 0.1, 600.0),
                            ("retry_max_seconds", 0.2, 3600.0)):
            try:
                self.config[key] = min(hi, max(lo, float(self.config.get(key) or DEFAULT_CONFIG[key])))
            except (TypeError, ValueError):
                self.config[key] = DEFAULT_CONFIG[key]

    def _apply_center_config(self, payload: dict[str, Any]) -> None:
        nested = payload.get("config") if isinstance(payload.get("config"), dict) else {}
        merged: dict[str, Any] = {}
        for key in _CONFIG_KEYS:
            if key in _TOP_KEYS and payload.get(key) is not None:
                merged[key] = payload[key]
            elif key in nested and nested[key] is not None:
                merged[key] = nested[key]
            elif payload.get(key) is not None:
                merged[key] = payload[key]
        self._apply_config_dict(merged)
        # local CLI overrides for pcap_upload must win
        if "pcap_upload" in self.config_overrides:
            self.config["pcap_upload"] = bool(self.config_overrides["pcap_upload"])
        self._apply_config_dict(self.config_overrides)
        version = payload.get("config_version")
        if version is not None:
            try:
                self.server_config_version = int(version)
                self.applied_config_version = int(version)
            except (TypeError, ValueError):
                pass
        try:
            self.queue.set_max_bytes(int(float(self.config.get("queue_max_mb") or 512) * 1024 * 1024))
        except (TypeError, ValueError):
            pass
        _write_json(self._config_file, {"config": self.config, "config_version": self.applied_config_version})

    # ---------------------------------------------------------------- enroll
    @classmethod
    def enroll(
        cls,
        data_dir: str | Path,
        center_url: str,
        enrollment_token: str,
        name: str,
        *,
        group_name: str | None = None,
        hostname: str | None = None,
        ip_address: str | None = None,
        platform: str | None = None,
        version: str = VERSION,
        capture_interface: str | None = None,
        transport: Any = None,
        **kwargs: Any,
    ) -> "ProbeAgent":
        base = normalize_center_url(center_url)
        client = ProbeClient(base, transport=transport)
        try:
            payload: dict[str, Any] = {
                "name": name,
                "hostname": hostname or socket.gethostname(),
                "platform": platform or sys.platform,
                "version": version,
            }
            if ip_address:
                payload["ip_address"] = ip_address
            if capture_interface:
                payload["capture_interface"] = capture_interface
            data = client.enroll(enrollment_token, payload)
            node_id = data["node_id"]
            node_secret = data["node_secret"]
            client.set_credentials(node_id, node_secret)
            try:
                cfg = client.get_config()
            except ProbeHTTPError:
                cfg = dict(data.get("config") or {})
                cfg.update({"node_id": node_id, "name": name, "group_name": data.get("group_name") or group_name,
                            "config_version": data.get("config_version", 1),
                            "heartbeat_interval_seconds": data.get("heartbeat_interval_seconds")})
        finally:
            client.close()
        dd = Path(data_dir)
        dd.mkdir(parents=True, exist_ok=True)
        node = {
            "node_id": node_id,
            "node_secret": node_secret,
            "center_url": base,
            "name": data.get("name") or name,
            "group_name": data.get("group_name") or group_name,
            "enrolled_at": _iso(_utcnow()),
        }
        _write_json(dd / "node.json", node, private=True)
        agent = cls(dd, base, node_id=node_id, node_secret=node_secret, transport=transport, **kwargs)
        if cfg:
            agent._apply_center_config(cfg)
        agent.log(f"enrolled as {node_id}")
        return agent

    # ------------------------------------------------------------- capture
    def _capture_source(self, now: float) -> tuple[bytes, str]:
        """Return (raw pcap bytes, filename)."""
        if self.pcap_path is not None:
            raw = self.pcap_path.read_bytes()
            return raw, self.pcap_path.name or "capture.pcap"
        if _release_edition():
            raise RuntimeError(
                "正式版探针不支持合成演示流量，请使用 --pcap 指定真实抓包文件或接入真实采集"
            )
        # Demo traffic: synthesise a fresh capture using the capture engine
        from app.domains.capture.demo_pcap import generate_demo_pcap_bytes

        base_time = datetime.fromtimestamp(now, tz=timezone.utc) - timedelta(seconds=120)
        raw = generate_demo_pcap_bytes(base_time=base_time)
        stamp = datetime.fromtimestamp(now, tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return raw, f"probe-{self.node_id or 'demo'}-{stamp}.pcap"

    def capture_cycle(self, *, now: float | None = None) -> dict[str, int]:
        """Analyse one capture and append record batches (and optionally the PCAP) to the queue."""
        from app.domains.capture.analyzer import analyze_capture_bytes

        from .worker import result_to_records

        ts = self._clock() if now is None else float(now)
        counts: dict[str, int] = {"flows": 0, "dns": 0, "tls": 0, "files": 0, "pcap": 0}
        if not self.capturing:
            return counts
        raw, filename = self._capture_source(ts)
        result = analyze_capture_bytes(raw)
        records = result_to_records(result)
        for data_type in ("flows", "dns", "tls", "files"):
            items = records.get(data_type) or []
            if not items:
                continue
            payload = json.dumps(items, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            row = self.queue.enqueue(data_type, payload, len(items), now=ts)
            counts[data_type] = len(items) if row is not None else 0
        if self.config.get("pcap_upload", True):
            row = self.queue.enqueue("pcap", raw, 1, is_pcap=True, meta={"filename": filename}, now=ts)
            counts["pcap"] = 1 if row is not None else 0
        self.capture_packets += int(result.packets_total or 0)
        self.capture_bytes += int(result.bytes_total or 0)
        return counts

    # -------------------------------------------------------------- upload
    def _build_envelope(self, row: dict[str, Any], now: float) -> bytes:
        records = json.loads(row["payload"].decode("utf-8"))
        envelope: dict[str, Any] = {
            "batch_id": row["batch_id"],
            "records": records,
            "seq_start": row["seq"],
            "seq_end": row["seq"],
            "sent_at": _iso(datetime.fromtimestamp(now, tz=timezone.utc)),
            "probe_version": VERSION,
        }
        # checksum = sha256(canonical JSON of the envelope without checksum_sha256)
        canonical = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
        envelope["checksum_sha256"] = _sha256_hex(canonical)
        return json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    def upload_due(self, *, now: float | None = None, limit: int = 50) -> int:
        """Upload due batches in seq order. Stops on first retryable failure."""
        ts = self._clock() if now is None else float(now)
        uploaded = 0
        for row in self.queue.due(now=ts, limit=limit):
            try:
                if row["is_pcap"]:
                    raw = row["payload"]
                    filename = (row.get("meta") or {}).get("filename") or "capture.pcap"
                    self.client.ingest_pcap(raw, filename, row["batch_id"], _sha256_hex(raw))
                else:
                    body = self._build_envelope(row, ts)
                    self.client.ingest(row["data_type"], body, use_gzip=self.use_gzip)
            except ProbeHTTPError as exc:
                self.last_error = str(exc)[:500]
                if exc.status_code in (413, 422) and exc.code in ("PAYLOAD_TOO_LARGE", "CHECKSUM_MISMATCH", "VALIDATION_ERROR"):
                    # Non-retryable for this payload (too big / malformed): drop it and count as dropped.
                    self.queue.drop(row["id"])
                    self.log(f"dropped batch {row['batch_id']}: {exc}")
                    continue
                self.queue.mark_failure(
                    row["id"],
                    now=ts,
                    base_seconds=float(self.config.get("retry_base_seconds") or 1.0),
                    max_seconds=float(self.config.get("retry_max_seconds") or 60.0),
                )
                break
            except Exception as exc:  # noqa: BLE001
                self.last_error = str(exc)[:500]
                self.queue.mark_failure(
                    row["id"],
                    now=ts,
                    base_seconds=float(self.config.get("retry_base_seconds") or 1.0),
                    max_seconds=float(self.config.get("retry_max_seconds") or 60.0),
                )
                break
            self.queue.mark_sent(row["id"])
            uploaded += 1
        return uploaded

    # ------------------------------------------------------------- heartbeat
    def send_heartbeat(self, *, now: float | None = None) -> dict[str, Any]:
        ts = self._clock() if now is None else float(now)
        stats = self.queue.stats()
        payload: dict[str, Any] = {
            "version": VERSION,
            "uptime_seconds": int(max(0.0, ts - self._start)),
            "backlog_count": stats["backlog_count"],
            "backlog_bytes": stats["backlog_bytes"],
            "dropped_count": stats["dropped_count"],
            "sent_count": stats["sent_count"],
            "capture_packets": self.capture_packets,
            "capture_bytes": self.capture_bytes,
            "clock_offset_ms": self.clock_offset_ms,
            "config_version": self.applied_config_version,
        }
        telemetry = _system_telemetry()
        payload.update(telemetry)
        if self.last_error:
            payload["last_error"] = self.last_error
        resp = self.client.heartbeat(payload)
        server_time = _parse_iso(resp.get("server_time"))
        if server_time is not None:
            self.clock_offset_ms = int(round((server_time - _utcnow()).total_seconds() * 1000))
        if resp.get("config_version") is not None:
            try:
                self.server_config_version = int(resp["config_version"])
            except (TypeError, ValueError):
                pass
        if self.server_config_version > self.applied_config_version:
            self._reload_config_inline()
        self.last_error = None
        return resp

    def _reload_config_inline(self) -> int:
        cfg = self.client.get_config()
        self._apply_center_config(cfg)
        return self.applied_config_version

    # -------------------------------------------------------------- commands
    def handle_commands(self, *, now: float | None = None) -> int:
        ts = self._clock() if now is None else float(now)
        handled = 0
        items = self.client.get_commands()
        for item in items:
            cid = item.get("id")
            command = item.get("command")
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            try:
                result = self._execute_command(command, payload, ts)
            except Exception as exc:  # noqa: BLE001
                try:
                    self.client.ack_command(cid, status="failed", error=str(exc)[:800])
                except ProbeHTTPError:
                    pass
                handled += 1
                continue
            try:
                self.client.ack_command(cid, status="success", result=result)
            except ProbeHTTPError:
                pass
            handled += 1
        return handled

    def _execute_command(self, command: str, payload: dict[str, Any], ts: float) -> dict[str, Any]:
        if command == "reload_config":
            version = self._reload_config_inline()
            return {"config_version": version, "applied": True}
        if command == "ping":
            return {"pong": True, "time": _iso(datetime.fromtimestamp(ts, tz=timezone.utc))}
        if command == "sync_now":
            uploaded = self.upload_due(now=ts)
            return {"uploaded": uploaded}
        if command == "start_capture":
            self.capturing = True
            self._next_capture_at = 0.0
            return {"capturing": True}
        if command == "stop_capture":
            self.capturing = False
            return {"capturing": False}
        if command == "restart_capture":
            self.capturing = True
            self._next_capture_at = 0.0
            return {"capturing": True, "restarted": True}
        if command == "upgrade":
            raise RuntimeError("probe self-upgrade is not supported by this build; upgrade via package manager")
        raise ValueError(f"unknown command: {command}")

    # ------------------------------------------------------------------ loop
    def run(
        self,
        *,
        stop_event: threading.Event | None = None,
        max_cycles: int | None = None,
        offline_seconds: float = 0.0,
        install_signals: bool = False,
    ) -> dict[str, Any]:
        now = self._clock()
        if offline_seconds and offline_seconds > 0:
            self.offline_until = now + float(offline_seconds)
        summary: dict[str, Any] = {
            "node_id": self.node_id,
            "cycles": 0,
            "captured": {"flows": 0, "dns": 0, "tls": 0, "files": 0, "pcap": 0},
            "uploaded": 0,
            "heartbeats": 0,
            "commands": 0,
            "offline_cycles": 0,
            "offline_seconds": float(offline_seconds or 0.0),
            "errors": [],
        }
        old_handlers = None
        if install_signals:
            import signal

            old_handlers = {}

            def _stop(signum, frame):  # noqa: ARG001
                if stop_event is not None:
                    stop_event.set()

            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    old_handlers[sig] = signal.getsignal(sig)
                    signal.signal(sig, _stop)
                except (ValueError, OSError):
                    pass
        try:
            while True:
                now = self._clock()
                offline = self.offline_until is not None and now < self.offline_until
                if self.offline_until is not None and not offline:
                    self.offline_until = None
                    self.log("back online; resuming uploads")
                # Capture always runs (also while offline)
                if now >= self._next_capture_at:
                    try:
                        counts = self.capture_cycle(now=now)
                        for key, value in counts.items():
                            summary["captured"][key] += int(value or 0)
                    except Exception as exc:  # noqa: BLE001
                        self.last_error = f"capture failed: {exc}"[:500]
                        summary["errors"].append(self.last_error)
                    interval = float(self.config.get("capture_interval_seconds") or 10.0)
                    self._next_capture_at = now + interval
                if offline:
                    summary["offline_cycles"] += 1
                else:
                    if now >= self._next_cmd_at:
                        try:
                            summary["commands"] += self.handle_commands(now=now)
                        except ProbeHTTPError as exc:
                            self.last_error = str(exc)[:500]
                        except Exception as exc:  # noqa: BLE001
                            self.last_error = str(exc)[:500]
                        self._next_cmd_at = now + min(2.0, float(self.config.get("heartbeat_interval_seconds") or 30.0))
                    if now >= self._next_heartbeat_at:
                        try:
                            self.send_heartbeat(now=now)
                            summary["heartbeats"] += 1
                        except ProbeHTTPError as exc:
                            self.last_error = str(exc)[:500]
                        except Exception as exc:  # noqa: BLE001
                            self.last_error = str(exc)[:500]
                        self._next_heartbeat_at = now + float(self.config.get("heartbeat_interval_seconds") or 30.0)
                    if now >= self._next_upload_at:
                        try:
                            summary["uploaded"] += self.upload_due(now=now)
                        except Exception as exc:  # noqa: BLE001
                            self.last_error = str(exc)[:500]
                        self._next_upload_at = now + float(self.config.get("upload_interval_seconds") or 5.0)
                summary["cycles"] += 1
                if max_cycles is not None and summary["cycles"] >= int(max_cycles):
                    break
                if stop_event is not None and stop_event.is_set():
                    break
                # Sleep until the next due action (bounded so stop_event stays responsive)
                now2 = self._clock()
                upcoming = [self._next_capture_at]
                if not offline:
                    upcoming.extend([self._next_heartbeat_at, self._next_upload_at, self._next_cmd_at])
                elif self.offline_until is not None:
                    upcoming.append(self.offline_until)
                delay = min(upcoming) - now2
                if delay < 0:
                    delay = 0.0
                delay = min(max(delay, 0.02), 1.0)
                if stop_event is not None:
                    stop_event.wait(delay)
                else:
                    self._sleep(delay)
            # Flush remaining due work and report the final backlog so the center
            # reflects an accurate post-run state (heartbeat is the config ack).
            now_end = self._clock()
            offline_end = self.offline_until is not None and now_end < self.offline_until
            if not offline_end:
                try:
                    summary["uploaded"] += self.upload_due(now=now_end)
                    self.send_heartbeat(now=now_end)
                    summary["heartbeats"] += 1
                except Exception as exc:  # noqa: BLE001
                    self.last_error = str(exc)[:500]
        finally:
            if install_signals and old_handlers:
                import signal

                for sig, handler in old_handlers.items():
                    try:
                        signal.signal(sig, handler)
                    except (ValueError, OSError):
                        pass
            try:
                stats = self.queue.stats()
            except Exception:  # noqa: BLE001
                stats = {}
            summary["backlog_count"] = stats.get("backlog_count", 0)
            summary["backlog_bytes"] = stats.get("backlog_bytes", 0)
            summary["dropped_count"] = stats.get("dropped_count", 0)
            summary["sent_count"] = stats.get("sent_count", 0)
        return summary

    def sync_once(self, *, now: float | None = None) -> dict[str, Any]:
        """One immediate capture -> upload -> heartbeat cycle (used by tests/CLI)."""
        ts = self._clock() if now is None else float(now)
        captured = self.capture_cycle(now=ts)
        uploaded = self.upload_due(now=ts)
        hb: dict[str, Any] = {}
        err: str | None = None
        try:
            hb = self.send_heartbeat(now=ts)
        except ProbeHTTPError as exc:
            err = str(exc)
        # second pass in case commands triggered a sync
        uploaded += self.upload_due(now=ts)
        stats = self.queue.stats()
        return {"captured": captured, "uploaded": uploaded, "heartbeat": hb, "error": err, **stats}

    def status(self) -> dict[str, Any]:
        stats = self.queue.stats()
        return {
            "node_id": self.node_id,
            "name": self.node_name,
            "center_url": self.center_url,
            "config_version": self.applied_config_version,
            "server_config_version": self.server_config_version,
            "capturing": self.capturing,
            "clock_offset_ms": self.clock_offset_ms,
            "last_error": self.last_error,
            "config": dict(self.config),
            **stats,
        }

    def close(self) -> None:
        try:
            self.client.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.queue.close()
        except Exception:  # noqa: BLE001
            pass
