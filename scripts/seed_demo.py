#!/usr/bin/env python3
"""溯澜 NDR 演示种子脚本（t18）。

通过后端各域的真实服务函数与采集回放生成可复现的演示环境。脚本只做编排，
数据与步骤定义在 backend/app/seeds/。

用法（在仓库根目录或任意目录运行均可）：

    python scripts/seed_demo.py                 # 对当前默认数据目录（<repo>/data）执行种子（幂等）
    python scripts/seed_demo.py --reset         # 先清空数据库与演示运行时文件再重新生成
    python scripts/seed_demo.py --data-dir DIR  # 指定数据目录（NDR_DATA_DIR）
    python scripts/seed_demo.py --json          # 机器可读的 JSON 结果

幂等：已成功的步骤会被跳过（标记保存在 system_settings 的内部键 demo.seed.*，不在
设置注册表中，不通过 /system/settings 暴露）；重复执行返回 already_seeded=true。
"""
from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import json
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))


def _configure_env(args: argparse.Namespace) -> Path:
    data_dir = Path(args.data_dir).resolve() if args.data_dir else (REPO_ROOT / "data").resolve()
    data_dir.mkdir(parents=True, exist_ok=True)
    # Environment must be set before app.core.config is imported.
    os.environ["NDR_DATA_DIR"] = str(data_dir)
    if not (os.environ.get("DATABASE_URL") or os.environ.get("NDR_DATABASE_URL")):
        raise SystemExit(
            "DATABASE_URL / NDR_DATABASE_URL must point to PostgreSQL, e.g. "
            "postgresql+psycopg://user@127.0.0.1:5432/sulan_ndr"
        )
    os.environ["NDR_DEMO_MODE"] = "true"
    # The script invokes run_demo_seeds() itself inside the app lifespan; keep the
    # startup hook from running a second pass.
    os.environ["NDR_SEED_DEMO"] = "false"
    os.environ["NDR_RESPONSE_LIVE_ENABLED"] = "false"
    os.environ["NDR_HOST_OPS_ENABLED"] = "false"
    os.environ.setdefault("NDR_LOG_LEVEL", "WARNING")
    return data_dir


def _print_summary(result: dict, data_dir: Path, reset_info: dict | None) -> None:
    out = sys.stdout
    if hasattr(out, "reconfigure"):
        try:
            out.reconfigure(encoding="utf-8")
        except Exception:  # noqa: BLE001
            pass
    print("溯澜 NDR 演示种子")
    print(f"  数据目录: {data_dir}")
    if reset_info is not None:
        print(f"  已重置: 清理文件 {reset_info.get('removed_files', 0)} 个，目录 {reset_info.get('removed_dirs', 0)} 个")
    print(f"  结果: ok={result.get('ok')}  version={result.get('version')}  already_seeded={result.get('already_seeded')}  耗时={result.get('duration_ms')}ms")
    for name, step in (result.get("steps") or {}).items():
        status = step.get("status")
        label = step.get("label", name)
        ms = step.get("duration_ms", 0)
        extra = ""
        if status == "failed":
            extra = f"  error={step.get('error')}"
        elif status == "done" and isinstance(step.get("info"), dict):
            info = step["info"]
            brief = {k: v for k, v in info.items() if isinstance(v, (int, float, str, bool))}
            extra = "  " + json.dumps(brief, ensure_ascii=False)
        print(f"  [{status}] {name} ({label}) {ms}ms{extra}")
    for w in result.get("warnings") or []:
        print(f"  警告: {w}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="溯澜 NDR 演示种子")
    parser.add_argument("--data-dir", default=None, help="数据目录（默认 <repo>/data 或 NDR_DATA_DIR）")
    parser.add_argument("--reset", action="store_true", help="先清空数据库与演示运行时文件再生成")
    parser.add_argument("--json", action="store_true", help="输出 JSON 结果")
    args = parser.parse_args(argv)

    if not args.data_dir and os.environ.get("NDR_DATA_DIR") and not args.reset:
        args.data_dir = os.environ["NDR_DATA_DIR"]
    data_dir = _configure_env(args)

    from fastapi.testclient import TestClient

    from app.main import app
    from app.seeds import SEED_VERSION, clear_demo_runtime_files, run_demo_seeds

    reset_info = None
    if args.reset:
        from app.core.db import dispose_engine, reset_db

        reset_info = clear_demo_runtime_files(data_dir)
        reset_db()
        dispose_engine()

    # Entering TestClient runs the application lifespan: DB init, scheduler/event bus,
    # domain startup hooks (builtin signatures, correlation rules, GeoIP demo seed).
    with TestClient(app) as _client:
        result = run_demo_seeds()
        result["seed_version"] = SEED_VERSION
        result["data_dir"] = str(data_dir)
        if reset_info is not None:
            result["reset"] = reset_info

    if args.json:
        text = json.dumps(result, ensure_ascii=False, indent=2, default=str)
        out = sys.stdout
        if hasattr(out, "reconfigure"):
            try:
                out.reconfigure(encoding="utf-8")
            except Exception:  # noqa: BLE001
                pass
        print(text)
    else:
        _print_summary(result, data_dir, reset_info)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())