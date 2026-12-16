#!/usr/bin/env python3
"""Sulan NDR probe launcher wrapper (packaged with every probe release).

This wrapper is executed by deploy/probe/run_probe.sh. It adds two capabilities
without modifying backend/probe:

* TLS trust controls for the packaged installer: PROBE_TLS_INSECURE=1 disables
  certificate verification (explicit opt-in, warned at startup) and
  PROBE_CA_CERT=/path/ca.pem adds a private CA while keeping public roots.
* Linux live capture on the configured interface via the shared capture engine
  (app.domains.capture.live_capture). PROBE_CAPTURE_MODE=demo forces demo
  traffic; PROBE_PCAP keeps the built-in replay behaviour. When live capture is
  not configured/available the agent logs a warning and falls back to demo
  traffic instead of silently pretending to capture.
"""
from __future__ import annotations

import os
import sys

# Never write bytecode even when launched directly without python -B.
sys.dont_write_bytecode = True

import ssl  # noqa: E402
import time  # noqa: E402
from pathlib import Path  # noqa: E402

_ORIGINAL_CREATE_DEFAULT_CONTEXT = ssl.create_default_context
_TRUTHY = {"1", "true", "yes", "on"}


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUTHY


def _entry_log(message: str) -> None:
    print(f"[probe-entry] {message}", file=sys.stderr, flush=True)


def _release_edition() -> bool:
    """True when the probe runs in the formal release edition (demo disabled)."""
    return (os.environ.get("NDR_EDITION") or "").strip().lower() == "release"


def _backend_dir() -> Path:
    override = os.environ.get("PROBE_BACKEND_DIR", "").strip()
    if override:
        return Path(override)
    return Path(__file__).resolve().parents[2] / "backend"


def apply_tls_overrides() -> str:
    """Apply PROBE_TLS_INSECURE / PROBE_CA_CERT to ssl default contexts.

    Returns the effective mode: "verify", "insecure" or "ca".
    """
    insecure = _env_truthy("PROBE_TLS_INSECURE")
    ca = os.environ.get("PROBE_CA_CERT", "").strip()
    if not insecure and not ca:
        ssl.create_default_context = _ORIGINAL_CREATE_DEFAULT_CONTEXT
        return "verify"
    if insecure:
        def _insecure_context(purpose=ssl.Purpose.SERVER_AUTH, *, cafile=None, capath=None, cadata=None):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx

        ssl.create_default_context = _insecure_context
        _entry_log("警告: PROBE_TLS_INSECURE=1 已禁用中心 TLS 证书校验（仅用于自签证书或受控测试环境）")
        return "insecure"
    ca_path = Path(ca)
    if not ca_path.is_file():
        raise RuntimeError(f"PROBE_CA_CERT 指定的证书文件不存在或不可读: {ca_path}")

    def _ca_context(purpose=ssl.Purpose.SERVER_AUTH, *, cafile=None, capath=None, cadata=None):
        ctx = _ORIGINAL_CREATE_DEFAULT_CONTEXT(purpose)
        ctx.load_verify_locations(cafile=str(ca_path))
        return ctx

    ssl.create_default_context = _ca_context
    _entry_log(f"TLS: 已加载中心 CA 证书 {ca_path}（并保留系统默认根证书）")
    return "ca"


def capture_live_pcap(interface: str, interval: float, max_packets: int, *, node_hint: str = "live"):
    """Capture raw packets from *interface* for *interval* seconds as pcap bytes."""
    from app.domains.capture.live_capture import iter_live_packets
    from app.domains.capture.pcap_io import build_pcap_bytes

    deadline = time.monotonic() + max(0.2, float(interval))
    packets = list(iter_live_packets(interface, deadline_monotonic=deadline, packet_limit=max(1, int(max_packets))))
    raw = build_pcap_bytes(packets, link_type=1)
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    safe = "".join(ch for ch in (node_hint or "live") if ch.isalnum() or ch in "._-") or "live"
    return raw, f"probe-{safe}-{stamp}.pcap"


def _warn_once(agent, key: str, message: str) -> None:
    seen = getattr(agent, "_probe_entry_messages", None)
    if seen is None:
        seen = set()
        setattr(agent, "_probe_entry_messages", seen)
    if key not in seen:
        seen.add(key)
        _entry_log(message)


def install_live_capture() -> bool:
    """Wrap ProbeAgent._capture_source so the packaged probe does real live capture."""
    import probe.agent as agent_mod

    agent_cls = agent_mod.ProbeAgent
    if getattr(agent_cls, "_probe_live_wrapper", False):
        return False
    original = agent_cls._capture_source

    def _capture_source(self, now: float):
        if self.pcap_path is not None:
            return original(self, now)
        release = _release_edition()
        mode = (os.environ.get("PROBE_CAPTURE_MODE") or "live").strip().lower()
        if mode in ("demo", "off"):
            return original(self, now)
        interface = (os.environ.get("PROBE_CAPTURE_INTERFACE") or self.config.get("capture_interface") or "").strip()
        if not interface:
            if release:
                raise RuntimeError(
                    "正式版探针未配置采集网卡（安装时 --interface 或中心 capture_interface），且正式版不支持合成演示流量；"
                    "请使用 --pcap 指定真实抓包文件或接入真实采集"
                )
            _warn_once(self, "no-interface", "未配置采集网卡（安装时 --interface 或中心 capture_interface），回退演示流量")
            return original(self, now)
        from app.domains.capture.interfaces import raw_capture_available, raw_capture_note

        if not raw_capture_available():
            note = raw_capture_note() or "原因未知"
            if release:
                raise RuntimeError(
                    f"正式版探针实时抓包不可用（{note}，网卡 {interface}），且正式版不支持合成演示流量；"
                    "请为探针授予 CAP_NET_RAW/root 并确认网卡存在"
                )
            _warn_once(self, "raw-unavailable:" + interface,
                       f"实时抓包不可用（{note}，网卡 {interface}），回退演示流量")
            return original(self, now)
        try:
            interval = float(self.config.get("capture_interval_seconds") or 10.0)
        except (TypeError, ValueError):
            interval = 10.0
        interval = max(0.2, min(interval, 60.0))
        try:
            max_packets = int(os.environ.get("PROBE_LIVE_MAX_PACKETS") or 20000)
        except ValueError:
            max_packets = 20000
        try:
            raw, filename = capture_live_pcap(interface, interval, max_packets, node_hint=str(self.node_id or "live"))
            _warn_once(self, "live-enabled:" + interface,
                       f"实时采集已启用：接口 {interface}（周期 {interval:g}s，最多 {max_packets} 包/周期）")
            return raw, filename
        except Exception as exc:  # noqa: BLE001 - live failures must degrade, never crash the agent
            try:
                self.last_error = f"live capture failed: {exc}"[:500]
            except Exception:  # noqa: BLE001
                pass
            if release:
                raise RuntimeError(f"正式版探针实时抓包失败（网卡 {interface}）：{exc}") from exc
            _warn_once(self, "live-error:" + interface + ":" + str(exc)[:80],
                       f"实时抓包失败（网卡 {interface}）：{exc}；回退演示流量")
            return original(self, now)

    _capture_source._probe_original = original  # type: ignore[attr-defined]
    agent_cls._capture_source = _capture_source
    agent_cls._probe_live_wrapper = True
    _entry_log("实时采集包装已启用（PROBE_CAPTURE_MODE=live 默认；PROBE_PCAP/MODE=demo 保持原行为）")
    return True


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        apply_tls_overrides()
    except Exception as exc:  # noqa: BLE001
        print(f"[probe-entry] error: {exc}", file=sys.stderr)
        return 2
    backend = _backend_dir()
    if str(backend) not in sys.path:
        sys.path.insert(0, str(backend))
    try:
        from probe.__main__ import main as probe_main
    except Exception as exc:  # noqa: BLE001
        print(f"[probe-entry] error: 无法加载探针模块（{backend}）: {exc}", file=sys.stderr)
        return 2
    try:
        install_live_capture()
    except Exception as exc:  # noqa: BLE001
        print(f"[probe-entry] warning: 实时采集包装初始化失败，继续使用内置采集行为: {exc}", file=sys.stderr)
    try:
        return int(probe_main(args) or 0)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else (0 if code is None else 1)


if __name__ == "__main__":
    raise SystemExit(main())
