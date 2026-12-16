"""CLI: python -m probe {enroll,run,once,status}."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from pathlib import Path

from .agent import VERSION, ProbeAgent
from .client import ProbeHTTPError, normalize_center_url


def _default_data_dir() -> str:
    return os.environ.get("PROBE_DATA_DIR") or str(Path.cwd() / "probe_data")


def _log(message: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    print(f"{stamp} {message}", file=sys.stderr, flush=True)


def _add_common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--data-dir", default=_default_data_dir(), help="本地数据目录（node.json/config.json/queue.db）")
    p.add_argument("--center", default=None, help="中心地址，如 http://127.0.0.1:8000")
    p.add_argument("--quiet", action="store_true", help="不输出过程日志")


def _add_capture(p: argparse.ArgumentParser) -> None:
    p.add_argument("--pcap", default=None, help="使用指定 PCAP 文件作为采集源（默认使用演示流量）")
    p.add_argument("--no-demo", action="store_true", help="不使用演示流量（仅配合 --pcap）")
    p.add_argument("--no-pcap-upload", action="store_true", help="不上传原始 PCAP（仅上传解析记录）")
    p.add_argument("--no-gzip", action="store_true", help="上传批次不使用 gzip 压缩")


def _build_agent(args: argparse.Namespace, *, with_transport: bool = False) -> ProbeAgent:
    overrides: dict[str, object] = {}
    if getattr(args, "capture_interval", None) is not None:
        overrides["capture_interval_seconds"] = args.capture_interval
    if getattr(args, "upload_interval", None) is not None:
        overrides["upload_interval_seconds"] = args.upload_interval
    if getattr(args, "heartbeat_interval", None) is not None:
        overrides["heartbeat_interval_seconds"] = args.heartbeat_interval
    if getattr(args, "no_pcap_upload", False):
        overrides["pcap_upload"] = False
    kwargs = dict(
        demo=not getattr(args, "no_demo", False),
        pcap_path=getattr(args, "pcap", None),
        use_gzip=not getattr(args, "no_gzip", False),
        config_overrides=overrides,
        log=None if getattr(args, "quiet", False) else _log,
    )
    return ProbeAgent(args.data_dir, args.center, **kwargs)


def _resolve_enroll_token(args: argparse.Namespace) -> str:
    """Resolve the one-time enrollment token: --token-file > env > --token.

    Passing secrets on the command line leaks them into shell history and the
    process list; the file and environment routes avoid that.
    """
    if getattr(args, "token_file", None):
        try:
            value = Path(args.token_file).read_text(encoding="utf-8").strip()
        except OSError as exc:
            print(f"error: cannot read --token-file: {exc}", file=sys.stderr)
            return ""
        if value:
            return value
    env_value = os.environ.get("NDR_ENROLL_TOKEN", "").strip()
    if env_value:
        return env_value
    return (getattr(args, "token", None) or "").strip()


def cmd_enroll(args: argparse.Namespace) -> int:
    if not args.center:
        print("error: --center is required for enroll", file=sys.stderr)
        return 2
    token = _resolve_enroll_token(args)
    if not token:
        print("error: enrollment token required (use --token-file, env NDR_ENROLL_TOKEN, or --token)", file=sys.stderr)
        return 2
    try:
        agent = ProbeAgent.enroll(
            args.data_dir,
            args.center,
            token,
            args.name,
            group_name=args.group_name,
            capture_interface=args.capture_interface,
            hostname=args.hostname,
            version=VERSION,
            demo=not args.no_demo,
            pcap_path=args.pcap,
            config_overrides={"pcap_upload": False} if args.no_pcap_upload else None,
            log=None if args.quiet else _log,
        )
    except ProbeHTTPError as exc:
        print(f"enroll failed: {exc}", file=sys.stderr)
        return 1
    out = agent.status()
    agent.close()
    print(json.dumps({"enrolled": True, "node_id": out["node_id"], "name": out["name"],
                      "group_name": out["group_name"] if "group_name" in out else None,
                      "config_version": out["config_version"], "data_dir": str(Path(args.data_dir).resolve())},
                     ensure_ascii=False, indent=2))
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    try:
        agent = _build_agent(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    stop = threading.Event()
    try:
        summary = agent.run(
            stop_event=stop,
            max_cycles=args.cycles,
            offline_seconds=args.offline_seconds,
            install_signals=True,
        )
    except KeyboardInterrupt:  # pragma: no cover
        summary = {"interrupted": True}
    finally:
        agent.close()
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_once(args: argparse.Namespace) -> int:
    try:
        agent = _build_agent(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        result = agent.sync_once()
    finally:
        agent.close()
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    try:
        agent = _build_agent(args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        out = agent.status()
    finally:
        agent.close()
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="probe", description="溯澜 NDR 分布式探针代理")
    parser.add_argument("--version", action="version", version=f"sulan-probe {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="使用注册令牌向中心注册并生成本地凭据")
    _add_common(p_enroll)
    _add_capture(p_enroll)
    p_enroll.add_argument("--token", default=None, help="一次性注册令牌（tje_...）；推荐改用 --token-file 或环境变量 NDR_ENROLL_TOKEN，避免进入 shell 历史/进程列表")
    p_enroll.add_argument("--token-file", default=None, help="从文件读取一次性注册令牌（推荐）")
    p_enroll.add_argument("--name", required=True, help="探针名称")
    p_enroll.add_argument("--group-name", default=None, help="探针分组（以令牌分组为准）")
    p_enroll.add_argument("--capture-interface", default=None)
    p_enroll.add_argument("--hostname", default=None)
    p_enroll.set_defaults(func=cmd_enroll)

    p_run = sub.add_parser("run", help="运行探针主循环（采集、排队、上传、心跳、执行命令）")
    _add_common(p_run)
    _add_capture(p_run)
    p_run.add_argument("--cycles", type=int, default=None, help="最多运行 N 个循环（默认持续运行）")
    p_run.add_argument("--offline-seconds", type=float, default=0.0, help="启动后模拟离线 N 秒（离线时继续采集并排队）")
    p_run.add_argument("--cycle-seconds", type=float, default=None, help="（保留参数）循环轮询上限秒数")
    p_run.add_argument("--capture-interval", type=float, default=None, help="覆盖采集周期（秒）")
    p_run.add_argument("--upload-interval", type=float, default=None, help="覆盖上传周期（秒）")
    p_run.add_argument("--heartbeat-interval", type=float, default=None, help="覆盖心跳周期（秒）")
    p_run.set_defaults(func=cmd_run)

    p_once = sub.add_parser("once", help="立即执行一次采集->上传->心跳")
    _add_common(p_once)
    _add_capture(p_once)
    p_once.set_defaults(func=cmd_once)

    p_status = sub.add_parser("status", help="查看本地队列与配置状态")
    _add_common(p_status)
    p_status.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "center", None):
        try:
            args.center = normalize_center_url(args.center)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
