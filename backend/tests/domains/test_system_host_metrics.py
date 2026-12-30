"""Tests for the system host metrics module: /api/v1/system/host/metrics.

Covers permissions, query validation, deterministic rate computation with a
fake collector and fake clock, degraded modes (missing sensors, psutil
unavailable, collector exceptions), ring-buffer history windowing, concurrency,
scheduler registration and a real-psutil smoke test.
"""
from __future__ import annotations

import copy
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

from app.core.scheduler import scheduler
from app.core.time import to_iso
from app.domains.system import hostmetrics as hm
from app.models.auth import AuditLog

BASE_TS = 1_700_000_000.0  # 2023-11-14T22:13:20Z
URL = "/api/v1/system/host/metrics"
HISTORY_KEYS = {
    "ts",
    "cpu_percent",
    "memory_percent",
    "net_sent_bps",
    "net_recv_bps",
    "disk_read_bps",
    "disk_write_bps",
    "load_1",
}
PROCESS_KEYS = {"pid", "name", "username", "cpu_percent", "memory_percent", "rss_bytes"}


def iso_at(epoch: float) -> str:
    return to_iso(datetime.fromtimestamp(epoch, tz=timezone.utc))


def default_raw() -> dict:
    return {
        "meta": {
            "psutil_available": True,
            "psutil_version": "7.2.2",
            "cpu": True,
            "per_core": True,
            "load_avg": True,
            "memory": True,
            "swap": True,
            "disks": True,
            "disk_io": True,
            "network": True,
            "network_speed": True,
            "processes": True,
            "process_username": True,
            "sensors_temperature": True,
            "sensors_fans": True,
            "sensors_battery": True,
        },
        "host": {
            "hostname": "ndr-host-01",
            "boot_time": BASE_TS - 3600.0,
            "os": "Linux",
            "kernel": "6.6.0-test",
            "arch": "x86_64",
            "cpu_model": "Fake CPU @ 2.00GHz",
            "cpu_count": 4,
        },
        "cpu_times": {
            "total": {"user": 100.0, "system": 50.0, "idle": 850.0},
            "per_core": [
                {"user": 50.0, "system": 25.0, "idle": 925.0},
                {"user": 40.0, "system": 20.0, "idle": 940.0},
            ],
        },
        "load_avg": [0.5, 0.4, 0.3],
        "memory": {
            "total": 16_000_000_000,
            "used": 6_000_000_000,
            "available": 10_000_000_000,
            "percent": 37.5,
            "swap_total": 2_000_000_000,
            "swap_used": 500_000_000,
            "swap_percent": 25.0,
        },
        "disks": [
            {
                "device": "/dev/sda1",
                "mountpoint": "/",
                "fstype": "ext4",
                "total": 100_000_000_000,
                "used": 40_000_000_000,
                "free": 60_000_000_000,
                "percent": 40.0,
            },
            {
                "device": "/dev/sdb1",
                "mountpoint": "/data",
                "fstype": "xfs",
                "total": 200_000_000_000,
                "used": 50_000_000_000,
                "free": 150_000_000_000,
                "percent": 25.0,
            },
        ],
        "disk_io": {
            "read_bytes": 100_000,
            "write_bytes": 200_000,
            "read_count": 10,
            "write_count": 20,
        },
        "network": {
            "interfaces": {
                "eth0": {
                    "is_up": True,
                    "speed_mbps": 1000.0,
                    "bytes_sent": 1000,
                    "bytes_recv": 2000,
                    "packets_sent": 10,
                    "packets_recv": 20,
                    "errin": 1,
                    "errout": 2,
                    "dropin": 3,
                    "dropout": 4,
                    "addresses": ["10.0.0.5"],
                },
                "lo": {
                    "is_up": True,
                    "speed_mbps": None,
                    "bytes_sent": 100,
                    "bytes_recv": 100,
                    "packets_sent": 1,
                    "packets_recv": 1,
                    "errin": 0,
                    "errout": 0,
                    "dropin": 0,
                    "dropout": 0,
                    "addresses": ["127.0.0.1"],
                },
            }
        },
        "processes": {
            "total": 120,
            "running": 3,
            "top": [
                {
                    "pid": 300,
                    "name": "worker",
                    "username": "svc",
                    "cpu_percent": 5.0,
                    "memory_percent": 2.5,
                    "rss_bytes": 50_000_000,
                },
                {
                    "pid": 100,
                    "name": "nginx",
                    "username": "www-data",
                    "cpu_percent": 40.0,
                    "memory_percent": 1.0,
                    "rss_bytes": 30_000_000,
                },
                {
                    "pid": 200,
                    "name": "java",
                    "username": "app",
                    "cpu_percent": 20.0,
                    "memory_percent": 10.0,
                    "rss_bytes": 500_000_000,
                },
            ],
            "collected_at": BASE_TS,
            "refreshing": False,
        },
        "sensors": {
            "temperatures": [
                {
                    "chip": "coretemp",
                    "label": "Core 0",
                    "current_c": 45.5,
                    "high_c": 80.0,
                    "critical_c": 100.0,
                }
            ],
            "fans": [{"chip": "thinkpad", "label": "fan1", "current_rpm": 3200}],
            "battery": {"percent": 88.0, "power_plugged": True, "secsleft_seconds": None},
        },
        "limitations": [],
    }


class FakeClock:
    def __init__(self, start: float = BASE_TS) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float = 2.0) -> None:
        self.now += float(seconds)


class FakeCollector:
    def __init__(self, raw: dict | None = None) -> None:
        self.raw = raw if raw is not None else default_raw()
        self.fail = False
        self.calls = 0
        self.last_top_n = None
        self.last_include = None
        self._lock = threading.Lock()

    def collect(self, top_n: int = 20, include_processes: bool = True) -> dict:
        with self._lock:
            self.calls += 1
        self.last_top_n = top_n
        self.last_include = include_processes
        if self.fail:
            raise RuntimeError("collector exploded")
        return copy.deepcopy(self.raw)


@pytest.fixture()
def fake_env(client, users):
    raw = default_raw()
    collector = FakeCollector(raw)
    clock = FakeClock(BASE_TS)
    sampler = hm.HostMetricsSampler(collector=collector, clock=clock)
    if scheduler.has_job(hm.SCHEDULER_JOB_NAME):
        scheduler.unregister(hm.SCHEDULER_JOB_NAME)
    hm.set_sampler(sampler)
    yield SimpleNamespace(sampler=sampler, collector=collector, clock=clock)
    hm.set_sampler(None)
    hm.ensure_scheduler_job()


def _advance_counters(env) -> None:
    raw = env.collector.raw
    raw["cpu_times"]["total"] = {"user": 110.0, "system": 60.0, "idle": 980.0}
    raw["cpu_times"]["per_core"] = [
        {"user": 60.0, "system": 30.0, "idle": 1010.0},
        {"user": 44.0, "system": 22.0, "idle": 1034.0},
    ]
    raw["disk_io"] = {
        "read_bytes": 104_096,
        "write_bytes": 204_096,
        "read_count": 12,
        "write_count": 24,
    }
    eth0 = raw["network"]["interfaces"]["eth0"]
    eth0["bytes_sent"] = 4000
    eth0["bytes_recv"] = 7000
    eth0["packets_sent"] = 20
    eth0["packets_recv"] = 40
    lo = raw["network"]["interfaces"]["lo"]
    lo["bytes_sent"] = 200
    lo["bytes_recv"] = 300
    lo["packets_sent"] = 3
    lo["packets_recv"] = 5
    env.clock.advance(2.0)


# ---------------------------------------------------------------------------
# Permissions and parameter validation
# ---------------------------------------------------------------------------
def test_requires_authentication_and_is_readonly(
    client, users, viewer_headers, analyst_headers, admin_headers, db_session
):
    assert client.get(URL).status_code == 401
    audit_before = db_session.query(AuditLog).count()
    for headers in (viewer_headers, analyst_headers, admin_headers):
        resp = client.get(URL, headers=headers)
        assert resp.status_code == 200, resp.text
        payload = resp.json()
        for key in (
            "collected_at",
            "host",
            "cpu",
            "memory",
            "disks",
            "disk_io",
            "network",
            "processes",
            "sensors",
            "history",
            "capabilities",
            "degraded",
            "limitations",
            "notes",
        ):
            assert key in payload, key
        assert payload["collected_at"].endswith("Z")
        assert isinstance(payload["capabilities"], dict)
        assert isinstance(payload["degraded"], bool)
        assert isinstance(payload["history"], list)
    db_session.expire_all()
    assert db_session.query(AuditLog).count() == audit_before


def test_query_parameter_boundaries(client, users, viewer_headers):
    bad_cases = [
        {"window_seconds": 59},
        {"window_seconds": 1801},
        {"window_seconds": "abc"},
        {"top_n": 0},
        {"top_n": 21},
        {"top_n": "x"},
        {"include_processes": "maybe"},
    ]
    for params in bad_cases:
        resp = client.get(URL, headers=viewer_headers, params=params)
        assert resp.status_code == 422, (params, resp.text)
        body = resp.json()
        assert body["error"]["code"] == "VALIDATION_ERROR"
        assert "message" in body["error"]

    for params, expected_key, expected_value in [
        ({"window_seconds": 60}, "window_seconds", 60),
        ({"window_seconds": 1800}, "window_seconds", 1800),
        ({"top_n": 1}, "top_n", 1),
        ({"top_n": 20}, "top_n", 20),
        ({"include_processes": "false"}, "include_processes", False),
        ({"include_processes": "true"}, "include_processes", True),
    ]:
        resp = client.get(URL, headers=viewer_headers, params=params)
        assert resp.status_code == 200, (params, resp.text)
        assert resp.json()[expected_key] == expected_value


# ---------------------------------------------------------------------------
# Deterministic snapshot and rate computation
# ---------------------------------------------------------------------------
def test_first_sample_shapes_and_zero_rates(fake_env, client, viewer_headers):
    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["collected_at"] == iso_at(BASE_TS)
    assert data["sample_interval_seconds"] == 2.0
    assert data["window_seconds"] == 300
    assert data["top_n"] == 5
    assert data["include_processes"] is True

    assert data["host"] == {
        "hostname": "ndr-host-01",
        "boot_time": iso_at(BASE_TS - 3600.0),
        "uptime_seconds": 3600,
        "os": "Linux",
        "kernel": "6.6.0-test",
        "arch": "x86_64",
        "cpu_model": "Fake CPU @ 2.00GHz",
        "cpu_count": 4,
    }
    assert data["cpu"] == {
        "percent": 0.0,
        "per_core": [0.0, 0.0],
        "load_avg": [0.5, 0.4, 0.3],
        "logical_cores": 4,
    }
    assert data["memory"] == {
        "total": 16_000_000_000,
        "used": 6_000_000_000,
        "available": 10_000_000_000,
        "percent": 37.5,
        "swap_total": 2_000_000_000,
        "swap_used": 500_000_000,
        "swap_percent": 25.0,
    }
    assert data["disks"] == [
        {
            "device": "/dev/sda1",
            "mountpoint": "/",
            "fstype": "ext4",
            "total": 100_000_000_000,
            "used": 40_000_000_000,
            "free": 60_000_000_000,
            "percent": 40.0,
        },
        {
            "device": "/dev/sdb1",
            "mountpoint": "/data",
            "fstype": "xfs",
            "total": 200_000_000_000,
            "used": 50_000_000_000,
            "free": 150_000_000_000,
            "percent": 25.0,
        },
    ]
    assert data["disk_io"] == {
        "read_bytes_per_sec": 0.0,
        "write_bytes_per_sec": 0.0,
        "read_iops": 0.0,
        "write_iops": 0.0,
        "read_bytes_total": 100_000,
        "write_bytes_total": 200_000,
    }

    interfaces = {item["name"]: item for item in data["network"]["interfaces"]}
    assert set(interfaces) == {"eth0", "lo"}
    assert interfaces["eth0"] == {
        "name": "eth0",
        "is_up": True,
        "speed_mbps": 1000.0,
        "bytes_sent_per_sec": 0.0,
        "bytes_recv_per_sec": 0.0,
        "packets_sent_per_sec": 0.0,
        "packets_recv_per_sec": 0.0,
        "err": 3,
        "drop": 7,
        "addresses": ["10.0.0.5"],
    }
    assert interfaces["lo"]["speed_mbps"] is None
    assert interfaces["lo"]["addresses"] == ["127.0.0.1"]
    assert interfaces["lo"]["err"] == 0
    assert interfaces["lo"]["drop"] == 0
    assert data["network"]["total_sent_per_sec"] == 0.0
    assert data["network"]["total_recv_per_sec"] == 0.0

    procs = data["processes"]
    assert procs["total"] == 120
    assert procs["running"] == 3
    assert procs["refreshing"] is False
    assert procs["collected_at"] == iso_at(BASE_TS)
    assert [p["pid"] for p in procs["top"]] == [100, 200, 300]
    assert [p["name"] for p in procs["top"]] == ["nginx", "java", "worker"]
    for item in procs["top"]:
        assert set(item) == PROCESS_KEYS
        assert item["username"] in {"www-data", "app", "svc"}

    assert data["sensors"] == {
        "temperatures": [
            {
                "chip": "coretemp",
                "label": "Core 0",
                "current_c": 45.5,
                "high_c": 80.0,
                "critical_c": 100.0,
            }
        ],
        "fans": [{"chip": "thinkpad", "label": "fan1", "current_rpm": 3200}],
        "battery": {"percent": 88.0, "power_plugged": True, "secsleft_seconds": None},
    }
    caps = data["capabilities"]
    assert caps["psutil_available"] is True
    assert caps["psutil_version"] == "7.2.2"
    for key in (
        "cpu",
        "cpu_per_core",
        "load_avg",
        "memory",
        "swap",
        "disks",
        "disk_io",
        "network",
        "network_speed",
        "processes",
        "process_username",
        "sensors_temperature",
        "sensors_fans",
        "sensors_battery",
    ):
        assert caps[key] is True, key
    assert caps["rates_available"] is False

    assert data["degraded"] is False
    assert data["limitations"] == []
    assert any("无前值采样" in note for note in data["notes"])

    assert len(data["history"]) == 1
    point = data["history"][0]
    assert set(point) == HISTORY_KEYS
    assert point == {
        "ts": iso_at(BASE_TS),
        "cpu_percent": 0.0,
        "memory_percent": 37.5,
        "net_sent_bps": 0.0,
        "net_recv_bps": 0.0,
        "disk_read_bps": 0.0,
        "disk_write_bps": 0.0,
        "load_1": 0.5,
    }
    assert fake_env.collector.calls == 1
    assert fake_env.collector.last_top_n == 20
    assert fake_env.collector.last_include is True


def test_second_sample_computes_rates_from_deltas(fake_env, client, viewer_headers):
    first = client.get(URL, headers=viewer_headers)
    assert first.status_code == 200
    _advance_counters(fake_env)

    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["collected_at"] == iso_at(BASE_TS + 2.0)
    assert data["host"]["uptime_seconds"] == 3602
    # CPU: prev busy=150 total=1000, cur busy=170 total=1150 => 20/150 = 13.33%
    assert data["cpu"]["percent"] == 13.33
    # Core 0: 15/100 = 15.0%, Core 1: 6/100 = 6.0%
    assert data["cpu"]["per_core"] == [15.0, 6.0]

    assert data["disk_io"] == {
        "read_bytes_per_sec": 2048.0,
        "write_bytes_per_sec": 2048.0,
        "read_iops": 1.0,
        "write_iops": 2.0,
        "read_bytes_total": 104_096,
        "write_bytes_total": 204_096,
    }

    interfaces = {item["name"]: item for item in data["network"]["interfaces"]}
    eth0 = interfaces["eth0"]
    assert eth0["bytes_sent_per_sec"] == 1500.0
    assert eth0["bytes_recv_per_sec"] == 2500.0
    assert eth0["packets_sent_per_sec"] == 5.0
    assert eth0["packets_recv_per_sec"] == 10.0
    lo = interfaces["lo"]
    assert lo["bytes_sent_per_sec"] == 50.0
    assert lo["bytes_recv_per_sec"] == 100.0
    assert lo["packets_sent_per_sec"] == 1.0
    assert lo["packets_recv_per_sec"] == 2.0
    assert data["network"]["total_sent_per_sec"] == 1550.0
    assert data["network"]["total_recv_per_sec"] == 2600.0

    assert data["capabilities"]["rates_available"] is True
    assert data["degraded"] is False
    assert data["limitations"] == []
    assert not any("无前值采样" in note for note in data["notes"])

    assert len(data["history"]) == 2
    assert data["history"][0]["ts"] == iso_at(BASE_TS)
    assert data["history"][1] == {
        "ts": iso_at(BASE_TS + 2.0),
        "cpu_percent": 13.33,
        "memory_percent": 37.5,
        "net_sent_bps": 1550.0,
        "net_recv_bps": 2600.0,
        "disk_read_bps": 2048.0,
        "disk_write_bps": 2048.0,
        "load_1": 0.5,
    }
    assert fake_env.collector.calls == 2

    # Within the 2s sampling interval the cached snapshot is reused.
    fake_env.clock.advance(1.5)
    cached = client.get(URL, headers=viewer_headers).json()
    assert cached["collected_at"] == iso_at(BASE_TS + 2.0)
    assert len(cached["history"]) == 2
    assert fake_env.collector.calls == 2


def test_include_processes_false_and_top_n_slicing(fake_env, client, viewer_headers):
    resp = client.get(URL, headers=viewer_headers, params={"top_n": 2})
    assert resp.status_code == 200
    data = resp.json()
    assert data["top_n"] == 2
    assert [p["pid"] for p in data["processes"]["top"]] == [100, 200]
    assert all(set(p) == PROCESS_KEYS for p in data["processes"]["top"])

    resp = client.get(
        URL,
        headers=viewer_headers,
        params={"include_processes": "false", "top_n": 1},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["include_processes"] is False
    assert data["processes"]["top"] == []
    assert data["processes"]["total"] is None
    assert data["processes"]["running"] is None
    assert data["processes"]["collected_at"] is None
    assert data["processes"]["refreshing"] is False
    assert data["capabilities"]["processes"] is False
    assert data["capabilities"]["process_username"] is False
    assert any("include_processes=false" in note for note in data["notes"])

    # The cached core was deep-copied: a later default request sees processes again.
    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["processes"]["total"] == 120
    assert [p["pid"] for p in data["processes"]["top"]] == [100, 200, 300]
    assert data["capabilities"]["processes"] is True
    assert data["capabilities"]["process_username"] is True
    assert not any("include_processes=false" in note for note in data["notes"])


# ---------------------------------------------------------------------------
# Degraded modes
# ---------------------------------------------------------------------------
def test_missing_sensors_are_reported_without_fabrication(
    fake_env, client, viewer_headers
):
    fake_env.collector.raw["sensors"] = {
        "temperatures": [],
        "fans": [],
        "battery": None,
    }
    for key in ("sensors_temperature", "sensors_fans", "sensors_battery"):
        fake_env.collector.raw["meta"][key] = False

    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["sensors"] == {"temperatures": [], "fans": [], "battery": None}
    caps = data["capabilities"]
    assert caps["sensors_temperature"] is False
    assert caps["sensors_fans"] is False
    assert caps["sensors_battery"] is False
    assert data["degraded"] is True
    limitations = " ".join(data["limitations"])
    assert "温度传感器不可用" in limitations
    assert "风扇转速传感器不可用" in limitations
    # Everything else is still reported.
    assert data["cpu"]["percent"] == 0.0
    assert data["memory"]["percent"] == 37.5
    assert data["processes"]["total"] == 120

    # Battery-only partial support: present battery is reported, others stay empty.
    fake_env.collector.raw["sensors"]["battery"] = {
        "percent": 72.5,
        "power_plugged": False,
        "secsleft_seconds": 3600,
    }
    fake_env.clock.advance(2.0)
    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["sensors"]["temperatures"] == []
    assert data["sensors"]["fans"] == []
    assert data["sensors"]["battery"] == {
        "percent": 72.5,
        "power_plugged": False,
        "secsleft_seconds": 3600,
    }
    assert data["capabilities"]["sensors_battery"] is True
    assert data["capabilities"]["sensors_temperature"] is False
    assert data["degraded"] is True


def test_psutil_unavailable_returns_200_with_null_fields(
    fake_env, client, viewer_headers
):
    collector = hm.PsutilCollector(
        psutil_module=None, importerror="No module named 'psutil'"
    )
    sampler = hm.HostMetricsSampler(collector=collector, clock=FakeClock(BASE_TS))
    hm.set_sampler(sampler)

    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["host"]["hostname"]
    assert data["host"]["os"]
    assert data["cpu"]["percent"] is None
    assert data["cpu"]["per_core"] == []
    assert data["cpu"]["load_avg"] is None
    assert data["memory"] == {
        "total": None,
        "used": None,
        "available": None,
        "percent": None,
        "swap_total": None,
        "swap_used": None,
        "swap_percent": None,
    }
    assert data["disks"] == []
    assert data["disk_io"] == {
        "read_bytes_per_sec": None,
        "write_bytes_per_sec": None,
        "read_iops": None,
        "write_iops": None,
        "read_bytes_total": None,
        "write_bytes_total": None,
    }
    assert data["network"] == {
        "interfaces": [],
        "total_sent_per_sec": None,
        "total_recv_per_sec": None,
    }
    assert data["processes"] == {
        "total": None,
        "running": None,
        "top": [],
        "collected_at": None,
        "refreshing": False,
    }
    assert data["sensors"] == {"temperatures": [], "fans": [], "battery": None}
    caps = data["capabilities"]
    assert caps["psutil_available"] is False
    assert caps["psutil_version"] is None
    for key in (
        "cpu",
        "cpu_per_core",
        "load_avg",
        "memory",
        "swap",
        "disks",
        "disk_io",
        "network",
        "network_speed",
        "processes",
        "process_username",
        "sensors_temperature",
        "sensors_fans",
        "sensors_battery",
        "rates_available",
    ):
        assert caps[key] is False, key
    assert data["degraded"] is True
    assert any("psutil 不可用" in item for item in data["limitations"])
    assert not any("无前值采样" in note for note in data["notes"])
    assert data["history"] == [
        {
            "ts": iso_at(BASE_TS),
            "cpu_percent": None,
            "memory_percent": None,
            "net_sent_bps": None,
            "net_recv_bps": None,
            "disk_read_bps": None,
            "disk_write_bps": None,
            "load_1": None,
        }
    ]


def test_collector_exception_degrades_then_recovers(
    fake_env, client, viewer_headers
):
    assert client.get(URL, headers=viewer_headers).status_code == 200
    _advance_counters(fake_env)

    fake_env.collector.fail = True
    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["degraded"] is True
    limitations = " ".join(data["limitations"])
    assert "采集异常: RuntimeError: collector exploded" in limitations
    assert "psutil 不可用" in limitations
    assert data["capabilities"]["psutil_available"] is False
    assert data["cpu"]["percent"] is None
    assert data["processes"]["top"] == []
    assert any("本次采集异常，前值已重置" in note for note in data["notes"])
    assert len(data["history"]) == 2
    assert data["history"][1]["cpu_percent"] is None

    fake_env.collector.fail = False
    fake_env.clock.advance(2.0)
    resp = client.get(URL, headers=viewer_headers)
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["degraded"] is False
    assert data["limitations"] == []
    assert data["capabilities"]["psutil_available"] is True
    # Baseline was reset by the failed sample, so rates are 0 until the next delta.
    assert data["capabilities"]["rates_available"] is False
    assert data["cpu"]["percent"] == 0.0
    assert any("无前值采样" in note for note in data["notes"])
    assert len(data["history"]) == 3
    assert fake_env.collector.calls == 3


# ---------------------------------------------------------------------------
# History ring buffer and window slicing
# ---------------------------------------------------------------------------
def test_history_window_and_ring_buffer():
    assert hm.SAMPLE_INTERVAL_SECONDS == 2.0
    assert hm.BUFFER_MAX_POINTS >= 900
    assert hm.BUFFER_MAX_POINTS * hm.SAMPLE_INTERVAL_SECONDS >= 1800

    clock = FakeClock(BASE_TS)
    sampler = hm.HostMetricsSampler(
        collector=FakeCollector(default_raw()), clock=clock
    )
    assert sampler.buffer_size == hm.BUFFER_MAX_POINTS
    for index in range(1100):
        if index > 0:
            clock.advance(2.0)
        sampler.sample()

    anchor = BASE_TS + 2.0 * 1099
    assert sampler.sample_count == 1100
    # Buffer keeps the last 1024 points (2046s of history); a 1800s window
    # covers samples with ts >= anchor - 1800 = BASE_TS + 398.
    snap_1800 = sampler.snapshot(window_seconds=1800, top_n=5, include_processes=True)
    hist = snap_1800["history"]
    assert len(hist) == 901
    assert hist[0]["ts"] == iso_at(anchor - 1800.0)
    assert hist[-1]["ts"] == iso_at(anchor)
    assert [p["ts"] for p in hist] == sorted(p["ts"] for p in hist)
    for point in hist:
        assert set(point) == HISTORY_KEYS
    assert snap_1800["window_seconds"] == 1800
    assert snap_1800["top_n"] == 5

    snap_60 = sampler.snapshot(window_seconds=60, top_n=5, include_processes=True)
    assert len(snap_60["history"]) == 31
    assert snap_60["history"][0]["ts"] == iso_at(anchor - 60.0)
    assert snap_60["history"][-1]["ts"] == iso_at(anchor)

    snap_300 = sampler.snapshot(window_seconds=300, top_n=5, include_processes=True)
    assert len(snap_300["history"]) == 151
    assert snap_300["history"][0]["ts"] == iso_at(anchor - 300.0)
    assert snap_300["history"] == sampler.history(300)
    assert sampler.sample_count == 1100  # reading snapshots never samples

    # A small ring buffer drops the oldest points.
    small = hm.HostMetricsSampler(
        collector=FakeCollector(default_raw()), clock=FakeClock(BASE_TS),
        buffer_size=10,
    )
    for index in range(15):
        if index > 0:
            small._clock.advance(2.0)
        small.sample()
    small_hist = small.history(1800)
    assert small.sample_count == 15
    assert len(small_hist) == 10
    assert small_hist[0]["ts"] == iso_at(BASE_TS + 2.0 * 5)
    assert small_hist[-1]["ts"] == iso_at(BASE_TS + 2.0 * 14)

    # Direct snapshot argument validation.
    with pytest.raises(ValueError):
        sampler.snapshot(window_seconds=59)
    with pytest.raises(ValueError):
        sampler.snapshot(window_seconds=1801)
    with pytest.raises(ValueError):
        sampler.snapshot(window_seconds=True)
    with pytest.raises(ValueError):
        sampler.snapshot(top_n=0)
    with pytest.raises(ValueError):
        sampler.snapshot(top_n=21)
    with pytest.raises(ValueError):
        sampler.snapshot(top_n=True)


def test_concurrent_sampling_is_thread_safe():
    collector = FakeCollector(default_raw())
    sampler = hm.HostMetricsSampler(collector=collector, clock=FakeClock(BASE_TS))

    def work(_index):
        out = []
        for _ in range(5):
            out.append(sampler.sample())
        return out

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(work, range(8)))

    assert sampler.sample_count == 40
    assert collector.calls == 40
    hist = sampler.history(1800)
    assert len(hist) == 40
    assert all(point["ts"] == iso_at(BASE_TS) for point in hist)

    # Mutating returned snapshots must not leak into the sampler state.
    first_core = results[0][0]
    first_core["cpu"]["percent"] = 999.0
    first_core["host"]["hostname"] = "tampered"
    fresh = sampler.snapshot(window_seconds=60, top_n=5, include_processes=True)
    assert fresh["cpu"]["percent"] == 0.0
    assert fresh["host"]["hostname"] == "ndr-host-01"
    assert collector.calls == 40


# ---------------------------------------------------------------------------
# Scheduler integration
# ---------------------------------------------------------------------------
def test_scheduler_job_registration_is_idempotent(
    fake_env, client, monkeypatch
):
    assert not scheduler.has_job(hm.SCHEDULER_JOB_NAME)

    assert hm.ensure_scheduler_job() is True
    assert hm.ensure_scheduler_job() is False
    jobs = [
        job for job in scheduler.list_jobs() if job["name"] == hm.SCHEDULER_JOB_NAME
    ]
    assert len(jobs) == 1
    assert jobs[0]["interval_seconds"] == 2.0
    job = scheduler.get_job(hm.SCHEDULER_JOB_NAME)
    assert job is not None
    assert job.interval_seconds == 2.0

    # Startup hook registers once and never duplicates an existing job.
    hm.on_startup()
    hm.on_startup()
    jobs = [
        job for job in scheduler.list_jobs() if job["name"] == hm.SCHEDULER_JOB_NAME
    ]
    assert len(jobs) == 1

    # Environment switch disables tick + startup registration.
    scheduler.unregister(hm.SCHEDULER_JOB_NAME)
    monkeypatch.setenv(hm.SCHEDULER_ENV, "0")
    assert hm.scheduler_enabled() is False
    assert hm.sample_tick() is None
    assert fake_env.sampler.sample_count == 0
    assert fake_env.collector.calls == 0
    hm.on_startup()
    assert not scheduler.has_job(hm.SCHEDULER_JOB_NAME)

    monkeypatch.setenv(hm.SCHEDULER_ENV, "1")
    assert hm.scheduler_enabled() is True
    hm.on_startup()
    assert scheduler.has_job(hm.SCHEDULER_JOB_NAME)
    assert hm.sample_tick() is None
    assert fake_env.sampler.sample_count == 1
    assert fake_env.collector.calls == 1


def test_sample_tick_never_raises(fake_env):
    class BrokenSampler:
        def sample(self):
            raise RuntimeError("sampler exploded")

    hm.set_sampler(BrokenSampler())
    assert hm.sample_tick() is None


def test_stale_snapshot_background_refresh_initialized_and_bounded(fake_env):
    """A stale snapshot must trigger the single-flight refresh without the
    missing ``_bg_refresh_running`` attribute crash (real-host 500), and a slow
    collector must not block the HTTP request beyond the bounded wait."""
    import time as _time

    # The sampler must always expose the single-flight flag from __init__.
    assert fake_env.sampler._bg_refresh_running is False

    first = fake_env.sampler.snapshot(window_seconds=60, top_n=5)
    assert first["collected_at"] == iso_at(BASE_TS)

    # Slow collector: stale snapshot must return promptly even though the
    # background refresh is still blocked inside collect().
    class SlowCollector(FakeCollector):
        def collect(self, top_n=20, include_processes=True):
            _time.sleep(1.0)
            return super().collect(top_n=top_n, include_processes=include_processes)

    slow_sampler = hm.HostMetricsSampler(
        collector=SlowCollector(default_raw()), clock=FakeClock(BASE_TS)
    )
    first = slow_sampler.snapshot(window_seconds=60, top_n=5)
    assert first["collected_at"] == iso_at(BASE_TS)
    slow_sampler._clock.advance(2.0)
    started = _time.monotonic()
    stale = slow_sampler.snapshot(window_seconds=60, top_n=5)
    elapsed = _time.monotonic() - started
    assert elapsed < 0.9, elapsed
    assert stale["collected_at"] == iso_at(BASE_TS)
    # Flag is reset once the background refresh settles.
    deadline = _time.monotonic() + 3.0
    while slow_sampler._bg_refresh_running and _time.monotonic() < deadline:
        _time.sleep(0.05)
    assert slow_sampler._bg_refresh_running is False
    assert slow_sampler.sample_count == 2


# ---------------------------------------------------------------------------
# Real psutil smoke test
# ---------------------------------------------------------------------------
def test_real_psutil_snapshot_structure():
    sampler = hm.HostMetricsSampler()
    data = sampler.snapshot(window_seconds=60, top_n=5, include_processes=True)
    try:
        assert data["collected_at"].endswith("Z")
        assert data["host"]["hostname"]
        assert data["host"]["cpu_count"] >= 1
        assert data["cpu"]["logical_cores"] >= 1
        assert data["cpu"]["percent"] is None or 0.0 <= data["cpu"]["percent"] <= 100.0
        assert isinstance(data["cpu"]["per_core"], list)
        mem = data["memory"]
        assert mem["total"] is not None and mem["total"] > 0
        assert mem["percent"] is not None
        assert isinstance(data["disks"], list)
        for disk in data["disks"]:
            assert set(disk) == {
                "device",
                "mountpoint",
                "fstype",
                "total",
                "used",
                "free",
                "percent",
            }
        assert set(data["disk_io"]) == {
            "read_bytes_per_sec",
            "write_bytes_per_sec",
            "read_iops",
            "write_iops",
            "read_bytes_total",
            "write_bytes_total",
        }
        assert isinstance(data["network"]["interfaces"], list)
        for item in data["network"]["interfaces"]:
            assert set(item) == {
                "name",
                "is_up",
                "speed_mbps",
                "bytes_sent_per_sec",
                "bytes_recv_per_sec",
                "packets_sent_per_sec",
                "packets_recv_per_sec",
                "err",
                "drop",
                "addresses",
            }
        procs = data["processes"]
        assert isinstance(procs["top"], list) and len(procs["top"]) <= 5
        for item in procs["top"]:
            assert set(item) == PROCESS_KEYS
        assert set(data["sensors"]) == {"temperatures", "fans", "battery"}
        assert data["capabilities"]["psutil_available"] is True
        assert isinstance(data["degraded"], bool)
        assert isinstance(data["limitations"], list)
        assert isinstance(data["notes"], list)
        assert len(data["history"]) >= 1
        assert set(data["history"][-1]) == HISTORY_KEYS
    finally:
        # Let any background process-refresh thread from Windows exit cleanly.
        pass
