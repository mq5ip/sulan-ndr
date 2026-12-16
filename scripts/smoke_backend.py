#!/usr/bin/env python3
"""溯澜 NDR 后端全链路冒烟脚本（T18）。

在隔离的临时数据目录中完成以下全流程并输出 Markdown 报告：

1. scripts/seed_demo.py --reset 在干净数据目录生成演示环境（再执行一次验证幂等）；
2. 启动真实 uvicorn app.main:app 子进程（演示模式、响应 live 与主机特权操作关闭）；
3. 用 httpx 依次验证认证/RBAC、资产、采集回放与解析、告警/事件/攻击链、检索与 PCAP 取证、
   威胁情报/沙箱（静态分析不执行样本）、检测规则与特征库、日志、分布式探针、看板、AI 降级、
   响应模拟（审批/回滚/拒绝/受保护目标/实时模式门控）、通知与播报、系统设置/服务/确认令牌、
   网络（模拟）、审计；
4. 生成 docs/SMOKE.md 并清理临时数据目录（不污染仓库 data/）。

用法（仓库根目录）：

    python scripts/smoke_backend.py                      # 运行并写入 docs/SMOKE.md
    python scripts/smoke_backend.py --no-markdown       # 只运行不写报告
    python scripts/smoke_backend.py --markdown out.md   # 写入指定路径
    python scripts/smoke_backend.py --keep-temp         # 保留临时数据目录（排障）
"""
from __future__ import annotations

import sys as _sys
_sys.dont_write_bytecode = True  # never leave .pyc in the source tree or release

import argparse
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

ROOT = Path(__file__).resolve().parents[1]
BACKEND = ROOT / "backend"
SEED_SCRIPT = ROOT / "scripts" / "seed_demo.py"
DEFAULT_MARKDOWN = ROOT / "docs" / "SMOKE.md"

DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "TestOnly@2026"
NEW_ADMIN_PASSWORD = "Smoke@2026!Pass"
VIEWER_PASSWORD = "Viewer@2026!Pass"

BT = chr(96)
PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
}


def _c(text: str) -> str:
    """Wrap text in inline-code backticks for the Markdown report."""
    return BT + text + BT


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for key in list(env):
        if key.startswith("NDR_") or key.startswith("TJ_"):
            env.pop(key, None)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def expect(cond: Any, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def jbody(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except Exception:  # noqa: BLE001
        raise AssertionError(f"响应不是 JSON（HTTP {resp.status_code}）: {resp.text[:200]!r}")


def expect_status(resp: httpx.Response, code: int) -> httpx.Response:
    if resp.status_code != code:
        raise AssertionError(f"HTTP {resp.status_code}（期望 {code}）: {resp.text[:300]}")
    return resp


def expect_error(resp: httpx.Response, status: int, code: str) -> dict[str, Any]:
    expect_status(resp, status)
    body = jbody(resp)
    err = body.get("error") if isinstance(body, dict) else None
    expect(isinstance(err, dict), f"错误响应缺少 error 对象: {str(body)[:200]}")
    expect(err.get("code") == code, f"error.code={err.get('code')!r}（期望 {code!r}）: {str(body)[:200]}")
    return err


def _list_from(body: Any) -> list[Any]:
    if isinstance(body, list):
        return body
    if isinstance(body, dict):
        for key in (
            "items", "rules", "engines", "detectors", "packages", "nodes", "batches",
            "sources", "entries", "channels", "routes", "deliveries", "actions",
            "firewalls", "policies", "vendors", "services", "interfaces",
        ):
            value = body.get(key)
            if isinstance(value, list):
                return value
    raise AssertionError(f"响应缺少列表字段: {str(body)[:240]}")


def _token_from(body: Any) -> str | None:
    if not isinstance(body, dict):
        return None
    for key in ("token", "plain_token", "access_token", "secret"):
        value = body.get(key)
        if isinstance(value, str) and value:
            return value
    for nested in ("item", "data", "api_token", "result"):
        sub = body.get(nested)
        if isinstance(sub, dict):
            value = _token_from(sub)
            if value:
                return value
    return None


def _summarize_info(info: Any) -> str:
    if not isinstance(info, dict):
        return str(info)[:200]
    parts: list[str] = []
    for key, value in info.items():
        if isinstance(value, (str, int, float, bool)):
            text = str(value)
            if len(text) > 60:
                text = text[:57] + "..."
            parts.append(f"{key}={text}")
        elif isinstance(value, dict):
            inner_parts = [
                f"{ik}={iv}" for ik, iv in value.items()
                if isinstance(iv, (str, int, float, bool, list))
            ]
            inner = ", ".join(inner_parts)
            if len(inner) > 140:
                inner = inner[:137] + "..."
            if inner:
                parts.append(f"{key}{{{inner}}}")
    text = "; ".join(parts)
    return text[:500] + ("..." if len(text) > 500 else "")


def _md_cell(value: Any) -> str:
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("|", "\\|")
    return text.strip()


# ---------------------------------------------------------------------------
# Check runner
# ---------------------------------------------------------------------------
class Smoke:
    def __init__(self) -> None:
        self.sections: list[dict[str, Any]] = []
        self.current: dict[str, Any] | None = None
        self.failures: list[dict[str, str]] = []
        self.notes: list[str] = []

    def section(self, title: str) -> None:
        self.current = {"title": title, "checks": []}
        self.sections.append(self.current)

    def _record(self, name: str, ok: bool, detail: str, ms: float | None = None) -> None:
        if self.current is None:
            self.section("未分组")
        assert self.current is not None
        self.current["checks"].append({"name": name, "ok": bool(ok), "detail": detail, "ms": ms})

    def check(self, name: str, fn: Callable[[], Any]) -> None:
        started = time.perf_counter()
        try:
            detail = fn()
            ok = True
        except Exception as exc:  # noqa: BLE001
            ok = False
            detail = f"{type(exc).__name__}: {exc}".strip()
            if isinstance(exc, AssertionError) and detail == "AssertionError:":
                detail = "断言失败"
            self.failures.append({"name": name, "trace": traceback.format_exc()})
        self._record(name, ok, "" if detail is None else str(detail), round((time.perf_counter() - started) * 1000, 1))

    def fail(self, name: str, detail: str) -> None:
        self._record(name, False, detail, 0.0)
        self.failures.append({"name": name, "trace": detail})

    @property
    def all_checks(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for section in self.sections:
            out.extend(section["checks"])
        return out

    @property
    def passed(self) -> int:
        return sum(1 for c in self.all_checks if c["ok"])

    @property
    def failed(self) -> int:
        return sum(1 for c in self.all_checks if not c["ok"])


# ---------------------------------------------------------------------------
# Seed + server orchestration
# ---------------------------------------------------------------------------
def run_seed(data_dir: Path, *, reset: bool, env: dict[str, str]) -> dict[str, Any]:
    cmd = [sys.executable, str(SEED_SCRIPT), "--data-dir", str(data_dir), "--json"]
    if reset:
        cmd.append("--reset")
    proc = subprocess.run(
        cmd, cwd=str(ROOT), env=env, capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=600,
    )
    out = proc.stdout or ""
    # 种子脚本在 JSON 之前会打印日志/提示行（如初始管理员日志），取第一个独立的 "{" 行起解析
    idx = -1
    for m in re.finditer(r"(?m)^\{\s*$", out):
        idx = m.start()
        break
    if idx < 0:
        idx = out.find("{")
    if idx < 0:
        raise RuntimeError(
            f"seed 脚本未输出 JSON（exit={proc.returncode}）\nSTDOUT: {out[-800:]}\nSTDERR: {(proc.stderr or '')[-800:]}"
        )
    try:
        payload = json.loads(out[idx:])
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"seed 脚本 JSON 解析失败: {exc}\nSTDOUT: {out[-800:]}\nSTDERR: {(proc.stderr or '')[-800:]}"
        )
    if not isinstance(payload, dict):
        raise RuntimeError(f"seed 脚本 JSON 不是对象: {str(payload)[:200]}")
    payload["_exit_code"] = proc.returncode
    payload["_stderr_tail"] = [ln for ln in (proc.stderr or "").strip().splitlines() if ln.strip()][-3:]
    return payload


class UvicornServer:
    def __init__(self, data_dir: Path, log_path: Path, env: dict[str, str]) -> None:
        self.data_dir = data_dir
        self.log_path = log_path
        self.env = env
        self.port = _free_port()
        self.proc: subprocess.Popen[bytes] | None = None
        self._log_file: Any = None

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def log_tail(self, lines: int = 40) -> str:
        try:
            text = self.log_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""
        tail = text.strip().splitlines()[-lines:]
        return "\n".join(tail)

    def start(self) -> None:
        env = dict(self.env)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["NDR_DATA_DIR"] = str(self.data_dir)
        env["DATABASE_URL"] = f"sqlite:///{(self.data_dir / 'ndr.db').as_posix()}"
        env["NDR_DEMO_MODE"] = "true"
        env["NDR_SEED_DEMO"] = "false"
        env["NDR_RESPONSE_LIVE_ENABLED"] = "false"
        env["NDR_HOST_OPS_ENABLED"] = "false"
        env["NDR_LOG_LEVEL"] = "WARNING"
        # The smoke script owns this throwaway data dir; pin a known bootstrap
        # password instead of relying on a production default (which no longer exists).
        env["NDR_INITIAL_ADMIN_PASSWORD"] = DEFAULT_ADMIN_PASSWORD
        self._log_file = open(self.log_path, "wb")
        self.proc = subprocess.Popen(
            [
                sys.executable, "-m", "uvicorn", "app.main:app",
                "--host", "127.0.0.1", "--port", str(self.port), "--log-level", "warning",
            ],
            cwd=str(BACKEND), env=env, stdout=self._log_file, stderr=subprocess.STDOUT,
        )

    def wait_ready(self, timeout: float = 120.0) -> float:
        started = time.perf_counter()
        deadline = started + timeout
        last_error = ""
        while time.perf_counter() < deadline:
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(
                    f"uvicorn 提前退出（exit={self.proc.returncode}）\n---- uvicorn 日志尾部 ----\n{self.log_tail()}"
                )
            try:
                resp = httpx.get(f"{self.base_url}/api/v1/health", timeout=2.0)
                if resp.status_code == 200:
                    return round(time.perf_counter() - started, 2)
                last_error = f"HTTP {resp.status_code}"
            except Exception as exc:  # noqa: BLE001
                last_error = f"{type(exc).__name__}: {exc}"
            time.sleep(0.25)
        raise RuntimeError(
            f"等待 /api/v1/health 超时（{timeout}s，最后错误：{last_error}）\n---- uvicorn 日志尾部 ----\n{self.log_tail()}"
        )

    def stop(self) -> None:
        proc = self.proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    pass
        if self._log_file is not None:
            try:
                self._log_file.close()
            except OSError:
                pass
            self._log_file = None


def _remove_tree(path: Path, attempts: int = 12) -> bool:
    for _ in range(attempts):
        if not path.exists():
            return True
        shutil.rmtree(path, ignore_errors=True)
        if not path.exists():
            return True
        time.sleep(0.4)
    return not path.exists()


# ---------------------------------------------------------------------------
# Markdown report
# ---------------------------------------------------------------------------
EXTERNAL_ROWS = [
    ("Linux 特权操作（服务重启、主机重启、网卡/路由/DNS 写入、原始套接字抓包）",
     "非 Linux 模拟路径（simulated=true, executed=false / 功能关闭返回 HOST_OPS_DISABLED）",
     "未以 root 在 Linux 上真实执行；真实执行路径需在 Linux 主机复核"),
    ("国产防火墙 live 下发",
     "门控 409 LIVE_MODE_DISABLED（默认关闭 live）；模拟设备执行 simulated=true",
     "未连接任何真实防火墙；适配器对真实设备的 REST/SSH 调用未验证"),
    ("远程 AI 模型",
     "无可用 Provider 时降级（is_fallback=true、provider=fallback）",
     "未配置真实 API Key，未调用任何远程模型服务"),
    ("企业微信/飞书/钉钉/Webhook/邮件外部投递",
     "演示渠道为禁用状态，未发起外呼；投递链路由自动化测试用 mock 覆盖",
     "未向真实 IM/SMTP 发送消息"),
    ("采集抓包（live 网卡）",
     "演示流量回放 + 演示探针批次入库",
     "未在真实镜像网卡上抓包"),
    ("特征库在线升级源", "内置/离线包与状态接口", "未联网拉取真实特征源"),
    ("Docker Compose / install.sh 一键部署", "未在本次冒烟中运行",
     "部署脚本由部署任务离线测试覆盖，需在 Linux 主机复核"),
    ("真实探针进程与断网续传", "演示探针节点（is_demo=true）的注册/心跳/批次入库",
     "真实探针进程/离线队列由 tests/distributed 自动化测试覆盖"),
]


def render_report(
    *,
    smoke: Smoke,
    started_at: datetime,
    elapsed_s: float,
    seed_first: dict[str, Any] | None,
    seed_second: dict[str, Any] | None,
    env_info: dict[str, Any],
    temp_note: str,
    exit_code: int,
) -> str:
    total = len(smoke.all_checks)
    lines: list[str] = []
    lines.append("# 溯澜 NDR 后端全链路冒烟报告")
    lines.append("")
    lines.append(f"> 本文件由 {_c('scripts/smoke_backend.py')} 自动生成（T18 集成冒烟），请勿手工编辑数值；重新运行即可刷新。  ")
    lines.append("> 冒烟环境为 **Windows 本地演示模式**（非 Linux）：所有 Linux 特权/真实设备行为均以模拟路径验证，未伪造真实执行结果。")
    lines.append("")
    lines.append("## 运行环境")
    lines.append("")
    lines.append("| 项目 | 值 |")
    lines.append("| --- | --- |")
    lines.append(f"| 生成时间（UTC） | {_iso(started_at)} |")
    lines.append(f"| 运行平台 | {_md_cell(env_info['platform'])} |")
    lines.append(f"| Python | {_md_cell(env_info['python'])} |")
    lines.append(f"| 后端版本 | {_md_cell(env_info.get('version') or '(未获取)')} |")
    lines.append(f"| 数据目录 | 临时目录（运行结束后自动删除，不污染仓库 {_c('data/')}；{_md_cell(temp_note)}） |")
    lines.append(
        f"| 启动方式 | {_c('scripts/seed_demo.py --data-dir <tmp> --reset')} → {_c('uvicorn app.main:app')}"
        f"（{_c('NDR_DEMO_MODE=true')}、{_c('NDR_SEED_DEMO=false')}、{_c('NDR_RESPONSE_LIVE_ENABLED=false')}、{_c('NDR_HOST_OPS_ENABLED=false')}） |"
    )
    lines.append("")
    lines.append("## 结果总览")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("| --- | --- |")
    lines.append(f"| 检查项总数 | {total} |")
    lines.append(f"| 通过 | {smoke.passed} |")
    lines.append(f"| 失败 | {smoke.failed} |")
    lines.append(f"| 耗时 | {elapsed_s:.1f} s |")
    lines.append(f"| 退出码 | {exit_code} |")
    lines.append("")
    lines.append(f"## 演示种子摘要（{_c('scripts/seed_demo.py')}）")
    lines.append("")
    if seed_first:
        steps = seed_first.get("steps") or {}
        lines.append("| 步骤 | 状态 | 耗时(ms) | 关键结果 |")
        lines.append("| --- | --- | --- | --- |")
        for name, step in steps.items():
            if not isinstance(step, dict):
                continue
            label = step.get("label", name)
            status = step.get("status", "")
            ms = step.get("duration_ms", "")
            info = step.get("info") if step.get("status") == "done" else step.get("error", "")
            lines.append(
                f"| {_md_cell(label)} ({_c(_md_cell(name))}) | {_md_cell(status)} | {_md_cell(ms)} | {_md_cell(_summarize_info(info))} |"
            )
        lines.append("")
        second_status = "未执行"
        if seed_second is not None:
            second_status = "already_seeded=true（未新增数据）" if seed_second.get("already_seeded") else "重新执行了步骤（幂等性需检查）"
        lines.append(
            f"- 种子版本：{_c(str(seed_first.get('version')))}；首次执行耗时 {seed_first.get('duration_ms')} ms；"
            f"重复执行（不带 {_c('--reset')}）：{second_status}。"
        )
    else:
        lines.append("- 种子未成功执行（详见下方失败明细）。")
    lines.append("")
    lines.append("## 检查明细")
    lines.append("")
    for section in smoke.sections:
        checks = section["checks"]
        ok_count = sum(1 for c in checks if c["ok"])
        lines.append(f"### {section['title']}（{ok_count}/{len(checks)} 通过）")
        lines.append("")
        lines.append("| 检查项 | 结果 | 耗时(ms) | 说明 |")
        lines.append("| --- | --- | --- | --- |")
        for c in checks:
            mark = "通过" if c["ok"] else "**失败**"
            ms = "" if c["ms"] is None else c["ms"]
            lines.append(f"| {_md_cell(c['name'])} | {mark} | {_md_cell(ms)} | {_md_cell(c['detail'])} |")
        lines.append("")
    if smoke.failures:
        lines.append("## 失败明细")
        lines.append("")
        for failure in smoke.failures:
            lines.append(f"### {failure['name']}")
            lines.append("")
            lines.append("~~~text")
            lines.append(failure["trace"].strip()[-3000:])
            lines.append("~~~")
            lines.append("")
    lines.append("## 外部依赖与降级验证声明")
    lines.append("")
    lines.append("本次冒烟在 Windows 演示模式下、完全离线完成（未联网、未使用 Docker、未接触真实设备），以下能力**未在真实外部环境验证**，仅验证了降级/模拟路径：")
    lines.append("")
    lines.append("| 能力 | 本次验证方式 | 说明 |")
    lines.append("| --- | --- | --- |")
    for cap, how, note in EXTERNAL_ROWS:
        lines.append(f"| {_md_cell(cap)} | {_md_cell(how)} | {_md_cell(note)} |")
    lines.append("")
    if smoke.notes:
        lines.append("## 备注")
        lines.append("")
        for note in smoke.notes:
            lines.append(f"- {note}")
        lines.append("")
    lines.append("## 复现步骤")
    lines.append("")
    lines.append("~~~bash")
    lines.append("# 在仓库根目录（Windows/Linux 均可，使用已安装依赖的 Python）")
    lines.append("python scripts/smoke_backend.py --markdown docs/SMOKE.md")
    lines.append("~~~")
    lines.append("")
    lines.append(
        "脚本行为：在系统临时目录创建隔离数据目录 → 运行 "
        + _c("scripts/seed_demo.py --reset --json")
        + " → 再次运行 seed 验证幂等 → 启动 "
        + _c("uvicorn app.main:app")
        + " 随机端口 → 执行全部检查 → 写报告 → 停止子进程并删除临时目录。"
    )
    lines.append("")
    lines.append("— 报告结束 —")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="溯澜 NDR 后端全链路冒烟（T18）")
    parser.add_argument("--markdown", default=str(DEFAULT_MARKDOWN), help="Markdown 报告输出路径（默认 docs/SMOKE.md）")
    parser.add_argument("--no-markdown", action="store_true", help="不写 Markdown 报告")
    parser.add_argument("--keep-temp", action="store_true", help="保留临时数据目录（排障用）")
    parser.add_argument("--health-timeout", type=float, default=120.0, help="等待 uvicorn 健康检查的超时秒数")
    return parser.parse_args(argv)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        pass
    smoke = Smoke()
    started_at = _utcnow()
    started = time.perf_counter()
    work_dir = Path(tempfile.mkdtemp(prefix="ndr_smoke_"))
    data_dir = work_dir / "data"
    log_path = work_dir / "uvicorn.log"
    env = _clean_env()
    # 临时数据目录专用初始口令：seed 子进程与 uvicorn 必须一致，首次登录后强制改密
    env["NDR_INITIAL_ADMIN_PASSWORD"] = DEFAULT_ADMIN_PASSWORD
    seed_first: dict[str, Any] | None = None
    seed_second: dict[str, Any] | None = None
    server = UvicornServer(data_dir, log_path, env)
    client: httpx.Client | None = None
    S: dict[str, Any] = {}
    env_info: dict[str, Any] = {
        "platform": platform.platform(),
        "python": f"{platform.python_version()} ({platform.python_implementation()})",
        "version": None,
    }
    temp_note = "已删除"
    exit_code = 1

    try:
        # ------------------------------------------------------------------
        # 0. Seed
        # ------------------------------------------------------------------
        smoke.section("0. 演示种子（scripts/seed_demo.py）")

        def _seed_first() -> str:
            nonlocal seed_first
            payload = run_seed(data_dir, reset=True, env=env)
            seed_first = payload
            expect(payload.get("_exit_code") == 0, f"exit={payload.get('_exit_code')}，warnings={payload.get('warnings')}")
            expect(payload.get("ok") is True, f"ok=false，warnings={payload.get('warnings')}")
            expect(payload.get("already_seeded") is False, "首次 --reset 不应 already_seeded")
            steps = payload.get("steps") or {}
            done = [name for name, step in steps.items() if isinstance(step, dict) and step.get("status") == "done"]
            expect(len(done) == len(steps) and len(steps) >= 9, f"完成步骤 {len(done)}/{len(steps)}")
            return f"version={payload.get('version')}，{len(done)} 个步骤完成，耗时 {payload.get('duration_ms')} ms"

        smoke.check("干净数据目录首次执行 seed（--reset）成功", _seed_first)

        def _seed_second() -> str:
            nonlocal seed_second
            payload = run_seed(data_dir, reset=False, env=env)
            seed_second = payload
            expect(payload.get("_exit_code") == 0, f"exit={payload.get('_exit_code')}")
            expect(payload.get("ok") is True, f"ok=false，warnings={payload.get('warnings')}")
            expect(payload.get("already_seeded") is True, "重复执行应 already_seeded=true")
            steps = payload.get("steps") or {}
            skipped = [name for name, step in steps.items() if isinstance(step, dict) and step.get("status") == "skipped"]
            expect(len(skipped) == len(steps), f"跳过 {len(skipped)}/{len(steps)} 步")
            return f"already_seeded=true，{len(skipped)} 步全部跳过，耗时 {payload.get('duration_ms')} ms"

        smoke.check("重复执行 seed 幂等（不新增数据）", _seed_second)

        # ------------------------------------------------------------------
        # Start server
        # ------------------------------------------------------------------
        started_ok = True
        startup_detail = ""
        try:
            server.start()
            ready_s = server.wait_ready(timeout=args.health_timeout)
            startup_detail = f"端口 {server.port}，{ready_s}s 后就绪"
        except Exception as exc:  # noqa: BLE001
            started_ok = False
            startup_detail = f"{type(exc).__name__}: {exc}"
        if not started_ok:
            smoke.section("1. 服务与版本")
            smoke.fail("uvicorn 启动并通过 /api/v1/health", startup_detail)
        else:
            client = httpx.Client(base_url=server.base_url, timeout=90.0)
            S["startup_detail"] = startup_detail
            _run_http_checks(smoke, client, S, env_info)
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:  # noqa: BLE001
                pass
        server.stop()
        if args.keep_temp:
            temp_note = f"已保留：{work_dir}"
            smoke.notes.append(f"临时目录已保留（--keep-temp）：{work_dir}")
        else:
            removed = _remove_tree(work_dir)
            temp_note = "已删除" if removed else f"清理失败，残留：{work_dir}"
            if not removed:
                smoke.notes.append(f"临时目录清理失败，请手工检查：{work_dir}")

    elapsed_s = time.perf_counter() - started
    exit_code = 0 if smoke.failed == 0 else 1
    if not args.no_markdown:
        report = render_report(
            smoke=smoke,
            started_at=started_at,
            elapsed_s=elapsed_s,
            seed_first=seed_first,
            seed_second=seed_second,
            env_info=env_info,
            temp_note=temp_note,
            exit_code=exit_code,
        )
        out_path = Path(args.markdown)
        if not out_path.is_absolute():
            out_path = (ROOT / out_path).resolve()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(report, encoding="utf-8")
        print(f"[smoke] 报告已写入: {out_path}")
    print(f"[smoke] 结果: {smoke.passed} passed, {smoke.failed} failed / {len(smoke.all_checks)} checks, {elapsed_s:.1f}s")
    for section in smoke.sections:
        for check in section["checks"]:
            if not check["ok"]:
                print(f"[smoke] FAIL [{section['title']}] {check['name']}: {check['detail'][:500]}")
    if args.keep_temp:
        print(f"[smoke] 临时目录保留在: {work_dir}")
    return exit_code


# ---------------------------------------------------------------------------
# HTTP checks
# ---------------------------------------------------------------------------
def _run_http_checks(smoke: Smoke, client: httpx.Client, S: dict[str, Any], env_info: dict[str, Any]) -> None:
    # ======================================================================
    # 1. Service & version
    # ======================================================================
    smoke.section("1. 服务与版本")

    def _health() -> str:
        resp = expect_status(client.get("/api/v1/health"), 200)
        body = jbody(resp)
        expect(body.get("status") == "ok", f"health.status={body.get('status')}")
        comps = body.get("components") or {}
        dbc = comps.get("database") or {}
        expect(dbc.get("status") == "ok", f"database 组件状态={dbc.get('status')}")
        env_info["version"] = body.get("version")
        return f"status=ok, version={body.get('version')}, uptime={body.get('uptime_seconds')}s, DB latency={dbc.get('latency_ms')}ms"

    smoke.check("GET /api/v1/health（服务与数据库）", _health)

    def _version() -> str:
        resp = expect_status(client.get("/api/v1/version"), 200)
        body = jbody(resp)
        expect(body.get("name") == "Sulan NDR", f"name={body.get('name')!r}")
        expect(body.get("api_version") == "v1", f"api_version={body.get('api_version')!r}")
        expect(bool(body.get("version")), "缺少 version")
        S["version"] = body.get("version")
        return f"name={body.get('name')}, version={body.get('version')}, api_version={body.get('api_version')}, python={body.get('python_version')}"

    smoke.check("GET /api/v1/version", _version)

    def _unknown_api() -> str:
        err = expect_error(client.get("/api/v1/this-route-does-not-exist"), 404, "NOT_FOUND")
        req_id = err.get("request_id")
        expect(bool(req_id), "错误响应缺少 request_id")
        return f"404 NOT_FOUND，request_id={req_id}"

    smoke.check("未知 /api/v1 路径返回 404 NOT_FOUND", _unknown_api)

    # ======================================================================
    # 2. Auth, RBAC, API tokens
    # ======================================================================
    smoke.section("2. 认证、RBAC 与 API 令牌")

    def _initial_login() -> str:
        resp = expect_status(
            client.post("/api/v1/auth/login", json={"username": DEFAULT_ADMIN_USERNAME, "password": DEFAULT_ADMIN_PASSWORD}),
            200,
        )
        body = jbody(resp)
        expect(body.get("must_change_password") is True, "初始管理员必须强制改密")
        expect(bool(body.get("access_token")), "缺少 access_token")
        S["pre_change_headers"] = {"Authorization": f"Bearer {body['access_token']}"}
        return f"access_token 已签发（expires_in={body.get('expires_in')}s），must_change_password=true"

    smoke.check("POST /auth/login（默认管理员首次登录）", _initial_login)

    def _password_gate() -> str:
        resp = client.get("/api/v1/assets", headers=S.get("pre_change_headers"))
        err = expect_error(resp, 403, "FORBIDDEN")
        details = err.get("details")
        reason = details.get("reason") if isinstance(details, dict) else None
        expect(reason == "password_change_required", f"details.reason={reason!r}（details={details!r}）")
        return "改密前访问 /assets 被拒：403 FORBIDDEN / details.reason=password_change_required"

    smoke.check("强制改密门控（改密前仅允许 auth 白名单端点）", _password_gate)

    def _change_password() -> str:
        expect_status(
            client.post(
                "/api/v1/auth/change-password",
                headers=S.get("pre_change_headers"),
                json={"current_password": DEFAULT_ADMIN_PASSWORD, "new_password": NEW_ADMIN_PASSWORD},
            ),
            200,
        )
        return "admin 修改初始密码成功"

    smoke.check("POST /auth/change-password（修改初始密码）", _change_password)

    def _old_password_rejected() -> str:
        resp = client.post("/api/v1/auth/login", json={"username": DEFAULT_ADMIN_USERNAME, "password": DEFAULT_ADMIN_PASSWORD})
        expect_status(resp, 401)
        return "旧密码登录返回 401"

    smoke.check("旧密码不再可登录", _old_password_rejected)

    def _new_login() -> str:
        resp = expect_status(
            client.post("/api/v1/auth/login", json={"username": DEFAULT_ADMIN_USERNAME, "password": NEW_ADMIN_PASSWORD}),
            200,
        )
        body = jbody(resp)
        expect(body.get("must_change_password") is False, "改密后 must_change_password 应为 false")
        token = body.get("access_token")
        expect(bool(token), "缺少 access_token")
        S["admin"] = {"Authorization": f"Bearer {token}"}
        user = body.get("user") or {}
        expect(user.get("role") == "admin", f"role={user.get('role')!r}")
        return f"新密码登录成功，role=admin，expires_in={body.get('expires_in')}s"

    smoke.check("POST /auth/login（新密码）并取得管理员令牌", _new_login)

    def _me() -> str:
        resp = expect_status(client.get("/api/v1/auth/me", headers=S["admin"]), 200)
        body = jbody(resp)
        expect(body.get("username") == "admin", f"username={body.get('username')!r}")
        expect(body.get("role") == "admin", f"role={body.get('role')!r}")
        return "GET /auth/me 返回 admin/admin"

    smoke.check("GET /auth/me", _me)

    def _api_token() -> str:
        resp = expect_status(
            client.post("/api/v1/api-tokens", headers=S["admin"], json={"name": "smoke-readonly", "scopes": ["assets:read"]}),
            201,
        )
        body = jbody(resp)
        plain = _token_from(body)
        expect(
            bool(plain) and str(plain).startswith("tj_"),
            f"未返回 tj_ 明文令牌（keys={list(body) if isinstance(body, dict) else type(body).__name__}）",
        )
        expect("assets:read" in json.dumps(body, ensure_ascii=False), "响应未回显 scopes=assets:read")
        S["api_token"] = plain
        return "创建 API 令牌成功（明文仅本次返回，scope=assets:read）"

    smoke.check("POST /api-tokens（创建只读 API 令牌）", _api_token)

    def _api_token_read() -> str:
        resp = expect_status(client.get("/api/v1/assets", headers={"X-API-Key": S["api_token"]}), 200)
        body = jbody(resp)
        expect(body.get("total", 0) >= 1, f"total={body.get('total')}")
        return f"X-API-Key 读取 /assets 成功（total={body.get('total')}）"

    smoke.check("API 令牌（X-API-Key）读取资产", _api_token_read)

    def _api_token_write_denied() -> str:
        resp = client.post(
            "/api/v1/assets",
            headers={"X-API-Key": S["api_token"]},
            json={"ip": "10.10.1.98", "hostname": "smoke-token-write"},
        )
        err = expect_error(resp, 403, "FORBIDDEN")
        return f"只读 scope 令牌写资产被拒（403 {err.get('code')}）"

    smoke.check("API 令牌 scope 限制（assets:read 不可写）", _api_token_write_denied)

    def _viewer_rbac() -> str:
        expect_status(
            client.post(
                "/api/v1/users",
                headers=S["admin"],
                json={"username": "smoke_viewer", "password": VIEWER_PASSWORD, "role": "viewer", "must_change_password": False},
            ),
            201,
        )
        login_resp = expect_status(
            client.post("/api/v1/auth/login", json={"username": "smoke_viewer", "password": VIEWER_PASSWORD}),
            200,
        )
        login_body = jbody(login_resp)
        expect(login_body.get("must_change_password") is False, "viewer 不应被强制改密")
        viewer_headers = {"Authorization": f"Bearer {login_body['access_token']}"}
        expect_status(client.get("/api/v1/assets", headers=viewer_headers), 200)
        write_resp = client.post(
            "/api/v1/assets",
            headers=viewer_headers,
            json={"ip": "10.10.1.97", "hostname": "smoke-viewer-write"},
        )
        err = expect_error(write_resp, 403, "FORBIDDEN")
        return f"viewer 可读 /assets（200），写资产被拒（403 {err.get('code')}）"

    smoke.check("RBAC：viewer 只读、不可创建资产", _viewer_rbac)

    admin = S["admin"]

    # ======================================================================
    # 3. Assets
    # ======================================================================
    smoke.section("3. 资产")

    def _assets_list() -> str:
        resp = expect_status(client.get("/api/v1/assets", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = body.get("items") or []
        expect(body.get("total", 0) >= 12, f"total={body.get('total')}")
        ips = [a.get("ip") for a in items]
        expect("10.10.1.21" in ips, f"缺少 10.10.1.21（前 5 个 ip={ips[:5]}）")
        S["asset"] = next(a for a in items if a.get("ip") == "10.10.1.21")
        return f"total={body.get('total')}，含 10.10.1.21（{S['asset'].get('hostname')}, id={S['asset']['id']}）"

    smoke.check("GET /assets（演示资产清单）", _assets_list)

    def _asset_detail() -> str:
        asset_id = S["asset"]["id"]
        resp = expect_status(client.get(f"/api/v1/assets/{asset_id}", headers=admin), 200)
        body = jbody(resp)
        asset = body.get("asset") if isinstance(body, dict) and isinstance(body.get("asset"), dict) else body
        expect(asset.get("ip") == "10.10.1.21", f"ip={asset.get('ip')!r}")
        return f"ip=10.10.1.21, hostname={asset.get('hostname')}, risk_level={asset.get('risk_level')}"

    smoke.check("GET /assets/{id}", _asset_detail)

    def _asset_profile() -> str:
        asset_id = S["asset"]["id"]
        resp = expect_status(client.get(f"/api/v1/assets/{asset_id}/profile", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict), "profile 不是对象")
        keys = [k for k in ("risk", "alerts", "incidents", "flows", "logs", "files", "timeline") if k in body]
        expect(len(keys) >= 3, f"profile 字段不完整: keys={list(body)[:15]}")
        return f"profile 含 {keys}"

    smoke.check("GET /assets/{id}/profile", _asset_profile)

    def _assets_stats() -> str:
        resp = expect_status(client.get("/api/v1/assets/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /assets/stats", _assets_stats)

    # ======================================================================
    # 4. Capture / parsing / recovered files
    # ======================================================================
    smoke.section("4. 采集回放与解析（流量 / DNS / TLS / 文件 / PCAP）")

    def _capture_tasks() -> str:
        resp = expect_status(client.get("/api/v1/capture/tasks", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 2, f"tasks={len(items)}（期望>=2 次回放任务）")
        modes = sorted({str(t.get("mode")) for t in items})
        return f"{len(items)} 个采集任务，mode={modes}"

    smoke.check("GET /capture/tasks（演示回放任务）", _capture_tasks)

    def _capture_flows() -> str:
        resp = expect_status(client.get("/api/v1/capture/flows", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 32, f"flows total={total}（期望>=32）")
        with_pcap = [f for f in items if f.get("pcap_file_id")]
        if with_pcap:
            S["flow_with_pcap"] = with_pcap[0]
        ips = {f.get("src_ip") for f in items} | {f.get("dst_ip") for f in items}
        expect("10.10.1.21" in ips, "流中未出现 10.10.1.21")
        return f"total={total}，其中 {len(with_pcap)} 条关联 PCAP，含内部主机 10.10.1.21"

    smoke.check("GET /capture/flows（解析后的流）", _capture_flows)

    def _capture_pcap() -> str:
        resp = expect_status(client.get("/api/v1/capture/pcaps", headers=admin, params={"page_size": 20}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, "没有 PCAP 文件")
        pcap = items[0]
        S["pcap"] = pcap
        dl = expect_status(client.get(f"/api/v1/capture/pcaps/{pcap['id']}/download", headers=admin), 200)
        raw = dl.content
        expect(len(raw) > 1000, f"下载大小={len(raw)}")
        expect(raw[:4] in PCAP_MAGICS, f"非 PCAP 魔数: {raw[:4].hex()}")
        return f"pcaps={len(items)}；下载 id={pcap['id']} 得到 {len(raw)} 字节，魔数 {raw[:4].hex()}（合法 PCAP）"

    smoke.check("GET /capture/pcaps 与 PCAP 下载", _capture_pcap)

    def _capture_dns_tls() -> str:
        dns = expect_status(client.get("/api/v1/capture/dns", headers=admin, params={"page_size": 50}), 200)
        tls = expect_status(client.get("/api/v1/capture/tls", headers=admin, params={"page_size": 50}), 200)
        dns_body, tls_body = jbody(dns), jbody(tls)
        dns_total = dns_body.get("total", len(_list_from(dns_body))) if isinstance(dns_body, dict) else len(_list_from(dns_body))
        tls_total = tls_body.get("total", len(_list_from(tls_body))) if isinstance(tls_body, dict) else len(_list_from(tls_body))
        expect(dns_total >= 1, f"dns total={dns_total}")
        expect(tls_total >= 1, f"tls total={tls_total}")
        return f"DNS 记录 {dns_total} 条，TLS 会话 {tls_total} 条"

    smoke.check("GET /capture/dns 与 /capture/tls", _capture_dns_tls)

    def _capture_files() -> str:
        resp = expect_status(client.get("/api/v1/capture/files", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"files total={total}")
        S["file"] = items[0]
        return f"还原文件 {total} 个；样本首项 filename={items[0].get('filename')} sha256={(items[0].get('sha256') or '')[:16]}..."

    smoke.check("GET /capture/files（文件还原）", _capture_files)

    def _capture_stats() -> str:
        resp = expect_status(client.get("/api/v1/capture/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict), "capture/stats 非对象")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /capture/stats", _capture_stats)

    # ======================================================================
    # 5. Alerts / incidents / attack chain
    # ======================================================================
    smoke.section("5. 告警、事件与攻击链")

    def _alerts_list() -> str:
        resp = expect_status(client.get("/api/v1/alerts", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 8, f"alerts total={total}（期望>=8）")
        S["alerts"] = items
        sources: dict[str, int] = {}
        for a in items:
            key = str(a.get("source") or a.get("engine") or "unknown")
            sources[key] = sources.get(key, 0) + 1
        sevs: dict[str, int] = {}
        for a in items:
            key = str(a.get("severity") or "unknown")
            sevs[key] = sevs.get(key, 0) + 1
        expect(any(a.get("severity") in ("critical", "high") for a in items), "缺少 high/critical 告警")
        return f"total={total}；按来源 {sources}；按级别 {sevs}"

    smoke.check("GET /alerts（IPS/AV/关联/行为等检测结果）", _alerts_list)

    def _alert_detail() -> str:
        alert = S["alerts"][0]
        resp = expect_status(client.get(f"/api/v1/alerts/{alert['id']}", headers=admin), 200)
        body = jbody(resp)
        detail = body.get("alert") if isinstance(body, dict) and isinstance(body.get("alert"), dict) else body
        expect(detail.get("id") == alert["id"], "告警 id 不一致")
        return f"id={alert['id']}, title={str(detail.get('title'))[:50]}, severity={detail.get('severity')}, source={detail.get('source')}"

    smoke.check("GET /alerts/{id}", _alert_detail)

    def _alerts_stats() -> str:
        resp = expect_status(client.get("/api/v1/alerts/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "alerts/stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /alerts/stats", _alerts_stats)

    def _incidents_list() -> str:
        resp = expect_status(client.get("/api/v1/incidents", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"incidents total={total}")
        incident = items[0]
        S["incident"] = incident
        return (
            f"total={total}；首个事件 id={incident.get('id')} uid={incident.get('incident_uid')} "
            f"severity={incident.get('severity')} status={incident.get('status')} alerts={incident.get('alert_count')}"
        )

    smoke.check("GET /incidents（关联生成的事件）", _incidents_list)

    def _incident_detail() -> str:
        incident_id = S["incident"]["id"]
        resp = expect_status(client.get(f"/api/v1/incidents/{incident_id}", headers=admin), 200)
        body = jbody(resp)
        detail = body.get("incident") if isinstance(body, dict) and isinstance(body.get("incident"), dict) else body
        expect(detail.get("id") == incident_id, "事件 id 不一致")
        keys = list(detail)[:14]
        return f"title={str(detail.get('title'))[:60]}；字段 {keys}"

    smoke.check("GET /incidents/{id}", _incident_detail)

    def _incident_timeline() -> str:
        incident_id = S["incident"]["id"]
        resp = expect_status(client.get(f"/api/v1/incidents/{incident_id}/timeline", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, f"timeline={len(items)}")
        return f"时间线 {len(items)} 条"

    smoke.check("GET /incidents/{id}/timeline", _incident_timeline)

    def _attack_chain() -> str:
        incident_id = S["incident"]["id"]
        resp = expect_status(client.get(f"/api/v1/incidents/{incident_id}/attack-chain", headers=admin), 200)
        body = jbody(resp)
        chain = body.get("chain")
        nodes = body.get("nodes") or []
        edges = body.get("edges") or []
        expect(isinstance(chain, dict), f"chain={type(chain).__name__}")
        expect(len(nodes) >= 3, f"nodes={len(nodes)}")
        expect(len(edges) >= 1, f"edges={len(edges)}")
        S["chain"] = {
            "id": chain.get("id"), "uid": chain.get("chain_uid"),
            "nodes": len(nodes), "edges": len(edges), "algorithm": chain.get("algorithm"),
        }
        return (
            f"chain {chain.get('chain_uid')}：{len(nodes)} 节点 / {len(edges)} 边，"
            f"algorithm={chain.get('algorithm')}，confidence={chain.get('confidence')}"
        )

    smoke.check("GET /incidents/{id}/attack-chain（攻击链图谱）", _attack_chain)

    def _attack_chains_list() -> str:
        resp = expect_status(client.get("/api/v1/attack-chains", headers=admin, params={"page_size": 20}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"attack-chains total={total}")
        return f"attack-chains total={total}"

    smoke.check("GET /attack-chains", _attack_chains_list)

    # ======================================================================
    # 6. Search & PCAP extraction
    # ======================================================================
    smoke.section("6. 全流量检索与 PCAP 取证")

    def _search_all() -> str:
        resp = expect_status(
            client.get("/api/v1/search", headers=admin, params={"q": "10.10.1.21", "scope": "all"}),
            200,
        )
        body = jbody(resp)
        expect(isinstance(body, dict), "search 响应非对象")
        groups = body.get("groups")
        expect(isinstance(groups, dict) and len(groups) >= 1, f"groups={str(groups)[:120]}")
        per_group = []
        total_sum = 0
        for name, group in groups.items():
            if isinstance(group, dict):
                g_total = int(group.get("total") or 0)
                total_sum += g_total
                if g_total:
                    per_group.append(f"{name}={g_total}")
        top_total = int(body.get("total") or 0)
        expect(max(top_total, total_sum) >= 1, f"检索无命中（groups={list(groups)}）")
        return f"q=10.10.1.21，命中分组 {per_group}；took_ms={body.get('took_ms')}"

    smoke.check("GET /search?q=10.10.1.21&scope=all（统一检索）", _search_all)

    def _search_flows() -> str:
        resp = expect_status(
            client.get("/api/v1/search", headers=admin, params={"q": "10.10.1.21", "scope": "flows"}),
            200,
        )
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"flows 检索 total={total}")
        return f"scope=flows total={total}（返回 {len(items)} 条）"

    smoke.check("GET /search?scope=flows（单域检索）", _search_flows)

    def _pcap_extract_window() -> str:
        now = _utcnow()
        start = _iso(now - timedelta(hours=3))
        end = _iso(now + timedelta(minutes=10))
        resp = expect_status(
            client.post(
                "/api/v1/search/pcap/extract",
                headers=admin,
                json={"mode": "window", "start": start, "end": end, "name": "smoke-extract", "max_packets": 500},
            ),
            201,
        )
        body = jbody(resp)
        pcap_file = body.get("pcap_file") or {}
        expect(pcap_file.get("id") is not None, f"缺少 pcap_file.id: {str(body)[:200]}")
        download_url = body.get("download_url") or f"/api/v1/capture/pcaps/{pcap_file['id']}/download"
        if not download_url.startswith("/api/v1"):
            download_url = f"/api/v1/capture/pcaps/{pcap_file['id']}/download"
        dl = expect_status(client.get(download_url, headers=admin), 200)
        raw = dl.content
        expect(len(raw) > 100, f"提取的 PCAP 太小: {len(raw)}")
        expect(raw[:4] in PCAP_MAGICS, f"非 PCAP 魔数: {raw[:4].hex()}")
        S["extracted_pcap"] = {"id": pcap_file.get("id"), "size": len(raw), "packets": pcap_file.get("packet_count")}
        return (
            f"提取出 PCAP id={pcap_file.get('id')}，{len(raw)} 字节（{raw[:4].hex()}），"
            f"packet_count={pcap_file.get('packet_count')}；下载 200"
        )

    smoke.check("POST /search/pcap/extract（时间窗提取 → 下载）", _pcap_extract_window)

    flow_with_pcap = S.get("flow_with_pcap")
    if flow_with_pcap is not None:
        def _pcap_extract_flow() -> str:
            resp = expect_status(
                client.post(
                    "/api/v1/search/pcap/extract",
                    headers=admin,
                    json={"mode": "flow", "ref_id": flow_with_pcap["id"], "name": "smoke-extract-flow"},
                ),
                201,
            )
            body = jbody(resp)
            pcap_file = body.get("pcap_file") or {}
            expect(pcap_file.get("id") is not None, f"缺少 pcap_file.id: {str(body)[:200]}")
            return f"按 flow id={flow_with_pcap['id']} 提取 PCAP id={pcap_file.get('id')} size={pcap_file.get('size_bytes')}"

        smoke.check("POST /search/pcap/extract（按 flow 提取）", _pcap_extract_flow)

    # ======================================================================
    # 7. Intel & sandbox
    # ======================================================================
    smoke.section("7. 威胁情报与沙箱（静态分析，不执行样本）")

    def _intel_iocs() -> str:
        resp = expect_status(client.get("/api/v1/intel/iocs", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 7, f"iocs total={total}（期望>=7）")
        expect(any(i.get("value") == "45.83.220.66" for i in items), "缺少演示 C2 IOC 45.83.220.66")
        return f"total={total}，含 C2 IOC 45.83.220.66"

    smoke.check("GET /intel/iocs（演示威胁情报）", _intel_iocs)

    def _intel_lookup() -> str:
        resp = expect_status(
            client.post("/api/v1/intel/lookup", headers=admin, json={"indicator": "45.83.220.66"}),
            200,
        )
        body = jbody(resp)
        local = body.get("local") or {}
        expect(local.get("matched") is True, f"local.matched={local.get('matched')!r}（body={str(body)[:240]}）")
        expect(body.get("verdict") in ("malicious", "suspicious"), f"verdict={body.get('verdict')!r}")
        return (
            f"indicator=45.83.220.66，verdict={body.get('verdict')}，score={body.get('score')}，"
            f"local.matched=true，degraded={body.get('degraded')}，sources={len(body.get('sources') or [])}"
        )

    smoke.check("POST /intel/lookup（本地 IOC 命中，无远程源时降级）", _intel_lookup)

    def _intel_lookup_unknown() -> str:
        resp = expect_status(
            client.post("/api/v1/intel/lookup", headers=admin, json={"indicator": "198.51.100.250"}),
            200,
        )
        body = jbody(resp)
        local = body.get("local") or {}
        expect(local.get("matched") is False, f"未收录地址不应命中（local={str(local)[:120]}）")
        return f"未知指标 normal 返回 200：verdict={body.get('verdict')}，local.matched=false，degraded={body.get('degraded')}"

    smoke.check("POST /intel/lookup（未知指标不报错）", _intel_lookup_unknown)

    def _intel_stats() -> str:
        resp = expect_status(client.get("/api/v1/intel/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "intel/stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /intel/stats", _intel_stats)

    def _sandbox_submit() -> str:
        file_item = S.get("file") or {}
        expect(file_item.get("id") is not None, "没有可用于沙箱提交的还原文件")
        resp = client.post(
            "/api/v1/intel/sandbox/submissions",
            headers=admin,
            json={"file_id": file_item["id"], "engine": "local_static"},
        )
        expect(resp.status_code in (200, 201), f"HTTP {resp.status_code}: {resp.text[:300]}")
        body = jbody(resp)
        sub = body.get("submission") if isinstance(body, dict) and isinstance(body.get("submission"), dict) else body
        expect(isinstance(sub, dict), "submission 非对象")
        report = sub.get("report") if isinstance(sub.get("report"), dict) else {}
        limitations = str(report.get("limitations") or sub.get("limitations") or "")
        expect(
            "未执行" in limitations or "静态" in limitations,
            f"报告缺少未执行声明（limitations={limitations!r}，keys={list(sub)[:12]}）",
        )
        expect(sub.get("engine") in (None, "local_static"), f"engine={sub.get('engine')!r}")
        return (
            f"HTTP {resp.status_code}；submission id={sub.get('id')} engine={sub.get('engine')} "
            f"verdict={sub.get('verdict')}；limitations={limitations[:60]}"
        )

    smoke.check("POST /intel/sandbox/submissions（本地静态分析，明确未执行样本）", _sandbox_submit)

    # ======================================================================
    # 8. Detection / signatures / analytics
    # ======================================================================
    smoke.section("8. 检测引擎、规则特征库与分析器")

    def _engines() -> str:
        resp = expect_status(client.get("/api/v1/detection/engines", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) == 6, f"engines={len(items)}（期望 ids/av/behavior/anomaly/intel/sandbox 共 6 个）")
        names = sorted(str(e.get("name")) for e in items)
        return f"6 个引擎：{names}"

    smoke.check("GET /detection/engines（6 个检测引擎）", _engines)

    def _ids_rules() -> str:
        resp = expect_status(client.get("/api/v1/detection/ids-rules", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"ids-rules total={total}")
        return f"IDS 规则 {total} 条（内置+自定义）"

    smoke.check("GET /detection/ids-rules（内置特征库已装载）", _ids_rules)

    def _av_sigs() -> str:
        resp = expect_status(client.get("/api/v1/detection/av-signatures", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"av-signatures total={total}")
        return f"AV 特征 {total} 条"

    smoke.check("GET /detection/av-signatures（内置特征库已装载）", _av_sigs)

    def _signatures_status() -> str:
        status_resp = expect_status(client.get("/api/v1/signatures/status", headers=admin), 200)
        status_body = jbody(status_resp)
        packages_resp = expect_status(client.get("/api/v1/signatures/packages", headers=admin, params={"page_size": 50}), 200)
        packages_body = jbody(packages_resp)
        packages = _list_from(packages_body)
        expect(len(packages) >= 2, f"packages={len(packages)}（期望 ips/av 内置包）")
        kinds = sorted({str(p.get("kind")) for p in packages})
        expect("ips" in kinds and "av" in kinds, f"包类型={kinds}")
        return f"特征库状态 keys={list(status_body)[:6]}；packages={len(packages)} kinds={kinds}"

    smoke.check("GET /signatures/status 与 /signatures/packages（内置离线特征库）", _signatures_status)

    def _analytics_detectors() -> str:
        resp = expect_status(client.get("/api/v1/analytics/detectors", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) == 13, f"detectors={len(items)}（期望 13 个内置分析检测器）")
        names = [str(d.get("name")) for d in items]
        for required_name in ("port_scan", "host_sweep", "brute_force", "dns_tunnel", "dga_domain", "c2_beacon",
                              "data_exfiltration", "traffic_anomaly", "lateral_movement", "long_connection",
                              "icmp_tunnel", "tor_anonymizer", "tls_anomaly"):
            expect(required_name in names, f"缺少检测器 {required_name}（detectors={names}）")
        return f"13 个分析检测器：{names}"

    smoke.check("GET /analytics/detectors（13 个内置检测器）", _analytics_detectors)

    def _analytics_stats() -> str:
        resp = expect_status(client.get("/api/v1/analytics/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "analytics/stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /analytics/stats", _analytics_stats)

    # ======================================================================
    # 9. Logs
    # ======================================================================
    smoke.section("9. 日志接入")

    def _log_sources() -> str:
        resp = expect_status(client.get("/api/v1/logs/sources", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"log sources total={total}")
        return f"日志源 {total} 个：{[s.get('name') for s in items][:4]}"

    smoke.check("GET /logs/sources", _log_sources)

    def _log_entries() -> str:
        resp = expect_status(client.get("/api/v1/logs/entries", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 10, f"log entries total={total}（期望>=10）")
        return f"日志条目 {total} 条（已归一化）"

    smoke.check("GET /logs/entries（日志归一化入库）", _log_entries)

    def _log_stats() -> str:
        resp = expect_status(client.get("/api/v1/logs/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "logs/stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /logs/stats", _log_stats)

    # ======================================================================
    # 10. Distributed probes
    # ======================================================================
    smoke.section("10. 分布式探针")

    def _probe_nodes() -> str:
        resp = expect_status(client.get("/api/v1/distributed/nodes", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, "没有探针节点")
        demo_nodes = [n for n in items if n.get("is_demo")]
        expect(len(demo_nodes) >= 1, "缺少 is_demo=true 的演示探针节点")
        node = demo_nodes[0]
        expect(node.get("status") == "online", f"演示节点 status={node.get('status')!r}（期望 online）")
        S["probe_node"] = node
        return f"{len(items)} 个节点：{node.get('node_id')}（{node.get('name')}，status={node.get('status')}，is_demo=true）"

    smoke.check("GET /distributed/nodes（演示探针节点在线）", _probe_nodes)

    def _probe_batches() -> str:
        resp = expect_status(client.get("/api/v1/distributed/batches", headers=admin, params={"page_size": 20}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 1, f"batches total={total}")
        return f"入库批次 {total} 个（含探针实时批次）"

    smoke.check("GET /distributed/batches", _probe_batches)

    def _dist_stats() -> str:
        resp = expect_status(client.get("/api/v1/distributed/stats", headers=admin), 200)
        body = jbody(resp)
        expect(isinstance(body, dict) and len(body) >= 1, "distributed/stats 为空")
        return f"stats keys={list(body)[:8]}"

    smoke.check("GET /distributed/stats", _dist_stats)

    # ======================================================================
    # 11. Dashboards
    # ======================================================================
    smoke.section("11. 态势看板数据接口（6 个）")

    def _dashboards() -> str:
        results = []
        for name in ("overview", "traffic", "threats", "topology", "geo", "attack-chains"):
            resp = expect_status(client.get(f"/api/v1/dashboards/{name}", headers=admin, params={"window": "24h"}), 200)
            body = jbody(resp)
            expect(isinstance(body, dict) and len(body) >= 1, f"{name} 响应为空")
            results.append(f"{name}({len(body)} keys)")
        return "全部 200：" + "，".join(results)

    smoke.check("GET /dashboards/{overview,traffic,threats,topology,geo,attack-chains}", _dashboards)

    # ======================================================================
    # 12. AI (degraded fallback)
    # ======================================================================
    smoke.section("12. AI 研判（无远程模型时的降级路径）")

    def _ai_status() -> str:
        resp = expect_status(client.get("/api/v1/ai/status", headers=admin), 200)
        body = jbody(resp)
        expect(body.get("degraded") is True, f"degraded={body.get('degraded')!r}（无远程 Provider 应为降级）")
        expect(body.get("mode") in ("fallback", "local"), f"mode={body.get('mode')!r}")
        return (
            f"degraded=true，mode={body.get('mode')}，default_provider={body.get('default_provider')}，"
            f"local_engine={body.get('local_engine')}"
        )

    smoke.check("GET /ai/status（未配置远程模型 → 降级）", _ai_status)

    def _ai_insights_list() -> str:
        resp = expect_status(client.get("/api/v1/ai/insights", headers=admin, params={"page_size": 20}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, "没有种子生成的事件研判")
        first = items[0]
        expect(first.get("is_fallback") is True, f"is_fallback={first.get('is_fallback')!r}")
        S["seed_insight_id"] = first.get("id")
        return (
            f"{len(items)} 条洞察；首条 kind={first.get('kind')} ref={first.get('ref_type')}:{first.get('ref_id')} "
            f"verdict={first.get('verdict')} is_fallback=true provider={first.get('provider')}"
        )

    smoke.check("GET /ai/insights（种子事件研判为本地降级结果）", _ai_insights_list)

    def _ai_insight_cache() -> str:
        incident_id = S["incident"]["id"]
        resp = client.post(
            "/api/v1/ai/insights",
            headers=admin,
            json={"kind": "incident_triage", "ref_type": "incident", "ref_id": incident_id},
        )
        expect(resp.status_code in (200, 201), f"HTTP {resp.status_code}: {resp.text[:300]}")
        body = jbody(resp)
        expect(
            resp.status_code == 200 and body.get("cached") is True,
            f"期望缓存命中 200 cached=true，实际 HTTP {resp.status_code} cached={body.get('cached')!r}",
        )
        insight = body.get("insight") if isinstance(body.get("insight"), dict) else body
        expect(insight.get("is_fallback") is True, f"is_fallback={insight.get('is_fallback')!r}")
        return (
            f"重复请求命中缓存：HTTP 200 cached=true，insight id={insight.get('id')}，"
            f"is_fallback=true，verdict={insight.get('verdict')}"
        )

    smoke.check("POST /ai/insights（相同输入命中缓存）", _ai_insight_cache)

    def _ai_chat() -> str:
        resp = expect_status(client.post("/api/v1/ai/conversations", headers=admin, json={"title": "冒烟会话"}), 201)
        body = jbody(resp)
        conv = body.get("conversation") if isinstance(body.get("conversation"), dict) else body
        conv_id = conv.get("id")
        expect(conv_id is not None, f"缺少会话 id: {str(body)[:200]}")
        msg_resp = expect_status(
            client.post(
                f"/api/v1/ai/conversations/{conv_id}/messages",
                headers=admin,
                json={"content": "请用一句话总结当前最需要关注的风险。", "stream": False},
            ),
            200,
        )
        msg_body = jbody(msg_resp)
        assistant = msg_body.get("assistant_message") or {}
        is_fallback = msg_body.get("is_fallback") is True or (isinstance(assistant, dict) and assistant.get("is_fallback") is True)
        expect(is_fallback, f"AI 对话未走降级（body keys={list(msg_body)[:10]}）")
        content = assistant.get("content") if isinstance(assistant, dict) else ""
        expect(bool(content), "降级回复内容为空")
        return f"会话 id={conv_id}；回复 provider={msg_body.get('provider')} is_fallback=true，内容 {len(str(content))} 字"

    smoke.check("POST /ai/conversations + /messages（降级回复）", _ai_chat)

    def _ai_report() -> str:
        resp = expect_status(
            client.post("/api/v1/ai/reports", headers=admin, json={"report_type": "daily", "format": "markdown"}),
            201,
        )
        body = jbody(resp)
        report = body.get("report") if isinstance(body.get("report"), dict) else body
        status = report.get("status")
        expect(status in ("ready", "failed"), f"status={status!r}")
        expect(status == "ready", f"降级报告生成失败: error={report.get('error')!r}")
        content = str(report.get("content_markdown") or "")
        expect(len(content) > 30, f"报告内容过短（{len(content)} 字）")
        return (
            f"report id={report.get('id')} status=ready，is_fallback={report.get('is_fallback')}，"
            f"标题={str(report.get('title'))[:40]}，正文 {len(content)} 字"
        )

    smoke.check("POST /ai/reports（日报，降级可生成）", _ai_report)

    # ======================================================================
    # 13. Response & firewall (simulated)
    # ======================================================================
    smoke.section("13. 响应处置与防火墙联动（模拟模式）")

    def _vendors() -> str:
        resp = expect_status(client.get("/api/v1/response/vendors", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) == 11, f"vendors={len(items)}（期望 11 个国产/通用厂商）")
        names = []
        for v in items:
            if isinstance(v, dict):
                names.append(str(v.get("vendor") or v.get("id") or v.get("name") or v.get("value") or ""))
            else:
                names.append(str(v))
        return f"11 个厂商适配：{names}"

    smoke.check("GET /response/vendors（国产防火墙厂商适配清单）", _vendors)

    def _firewalls() -> str:
        resp = expect_status(client.get("/api/v1/response/firewalls", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, "没有防火墙设备")
        S["firewall"] = items[0]
        return (
            f"{len(items)} 台设备；首台 id={items[0]['id']} name={items[0].get('name')} "
            f"vendor={items[0].get('vendor')} mode={items[0].get('mode')} is_simulated={items[0].get('is_simulated')}"
        )

    smoke.check("GET /response/firewalls（演示模拟设备）", _firewalls)

    def _policies() -> str:
        resp = expect_status(client.get("/api/v1/response/policies", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 2, f"policies={len(items)}")
        brief = [(p.get("name"), p.get("mode"), p.get("dry_run")) for p in items][:3]
        return f"{len(items)} 条响应策略：{brief}"

    smoke.check("GET /response/policies（默认审批 + 演练策略）", _policies)

    def _actions_list() -> str:
        resp = expect_status(client.get("/api/v1/response/actions", headers=admin, params={"page_size": 100}), 200)
        body = jbody(resp)
        items = _list_from(body)
        pending = [a for a in items if a.get("status") == "pending_approval"]
        success = [a for a in items if a.get("status") == "success"]
        expect(len(pending) >= 2, f"pending_approval={len(pending)}（期望>=2）")
        expect(len(success) >= 1, f"success={len(success)}（期望>=1，来自 dry_run 策略）")
        expect(all(a.get("is_simulated") for a in items), "存在非模拟动作（冒烟环境不应有真实动作）")
        S["pending_actions"] = pending
        return f"{len(items)} 个动作：pending_approval={len(pending)}，success(dry_run)={len(success)}，is_simulated 全为 true"

    smoke.check("GET /response/actions（种子动作：待审批 + dry_run 成功）", _actions_list)

    def _action_approve_and_rollback() -> str:
        pending = S.get("pending_actions") or []
        expect(len(pending) >= 2, "待审批动作不足 2 个")
        a1 = pending[0]
        approved = expect_status(
            client.post(f"/api/v1/response/actions/{a1['id']}/approve", headers=admin, json={"note": "冒烟审批"}),
            200,
        )
        ap_body = jbody(approved)
        ap = ap_body.get("action") if isinstance(ap_body.get("action"), dict) else ap_body
        expect(ap.get("status") == "success", f"审批后 status={ap.get('status')!r}")
        result = ap.get("result") if isinstance(ap.get("result"), dict) else {}
        expect(result.get("simulated") is True and result.get("executed") is False, f"result={str(result)[:200]}")
        expect(ap.get("is_simulated") is True, "is_simulated 应为 true")
        rb = expect_status(client.post(f"/api/v1/response/actions/{a1['id']}/rollback", headers=admin, json={}), 201)
        rb_body = jbody(rb)
        comp = rb_body.get("action") or {}
        expect(comp.get("rollback_of_id") == a1["id"], f"rollback_of_id={comp.get('rollback_of_id')!r}")
        expect(comp.get("action_type") == "unblock_ip", f"补偿动作类型={comp.get('action_type')!r}")
        # 非 dry_run 动作的补偿遵循同一审批语义：默认进入 pending_approval，原动作保持 success 直到补偿成功
        expect(rb_body.get("original_status") == "success", f"补偿待审批时 original_status={rb_body.get('original_status')!r}")
        expect(comp.get("status") == "pending_approval", f"补偿动作 status={comp.get('status')!r}（期望 pending_approval）")
        expect(comp.get("is_simulated") is True, "补偿动作 is_simulated 应为 true")
        comp_approved = expect_status(
            client.post(f"/api/v1/response/actions/{comp['id']}/approve", headers=admin, json={"note": "冒烟审批回滚补偿"}),
            200,
        )
        ca_body = jbody(comp_approved)
        ca = ca_body.get("action") if isinstance(ca_body.get("action"), dict) else ca_body
        expect(ca.get("status") == "success", f"补偿审批后 status={ca.get('status')!r}")
        ca_result = ca.get("result") if isinstance(ca.get("result"), dict) else {}
        expect(ca_result.get("simulated") is True and ca_result.get("executed") is False, f"补偿 result={str(ca_result)[:200]}")
        orig = expect_status(client.get(f"/api/v1/response/actions/{a1['id']}", headers=admin), 200)
        orig_body = jbody(orig)
        orig_act = orig_body.get("action") if isinstance(orig_body.get("action"), dict) else orig_body
        expect(orig_act.get("status") == "rolled_back", f"补偿成功后原动作 status={orig_act.get('status')!r}")
        S["rolled_back_action_id"] = a1["id"]
        S["rejected_action"] = pending[1]
        return (
            f"approve id={a1['id']} → success（simulated=true, executed=false）；"
            f"rollback → 201 补偿动作 id={comp.get('id')}（unblock_ip，pending_approval）；"
            f"审批补偿 → success，原动作置 rolled_back"
        )

    smoke.check("POST /response/actions/{id}/approve 与 /rollback（审批→模拟执行→补偿待审批→补偿成功→原动作 rolled_back）", _action_approve_and_rollback)

    def _action_reject() -> str:
        a2 = S.get("rejected_action")
        expect(a2 is not None, "没有可拒绝的动作")
        resp = expect_status(
            client.post(f"/api/v1/response/actions/{a2['id']}/reject", headers=admin, json={"reason": "冒烟拒绝"}),
            200,
        )
        body = jbody(resp)
        act = body.get("action") if isinstance(body.get("action"), dict) else body
        expect(act.get("status") == "rejected", f"status={act.get('status')!r}")
        return f"reject id={a2['id']} → status=rejected"

    smoke.check("POST /response/actions/{id}/reject（拒绝待审批动作）", _action_reject)

    def _action_dry_run() -> str:
        device = S["firewall"]
        resp = expect_status(
            client.post(
                "/api/v1/response/actions",
                headers=admin,
                json={
                    "action_type": "block_ip",
                    "target_value": "198.51.100.77",
                    "firewall_device_id": device["id"],
                    "dry_run": True,
                    "reason": "冒烟 dry-run",
                },
            ),
            201,
        )
        body = jbody(resp)
        act = body.get("action") if isinstance(body.get("action"), dict) else body
        expect(act.get("status") == "success", f"status={act.get('status')!r}")
        expect(act.get("dry_run") is True, f"dry_run={act.get('dry_run')!r}")
        expect(act.get("is_simulated") is True, "is_simulated 应为 true")
        result = act.get("result") if isinstance(act.get("result"), dict) else {}
        expect(result.get("simulated") is True and result.get("executed") is False, f"result={str(result)[:200]}")
        return "创建 dry_run block_ip → 201 status=success，is_simulated=true，result.executed=false，未下发真实设备"

    smoke.check("POST /response/actions（dry_run 立即模拟执行）", _action_dry_run)

    def _action_blocked_target() -> str:
        device = S["firewall"]
        resp = client.post(
            "/api/v1/response/actions",
            headers=admin,
            json={
                "action_type": "block_ip",
                "target_value": "127.0.0.1",
                "firewall_device_id": device["id"],
                "dry_run": True,
                "reason": "冒烟受保护目标",
            },
        )
        err = expect_error(resp, 400, "TARGET_BLOCKED")
        return f"封禁 127.0.0.1 被拒：400 TARGET_BLOCKED（details={str(err.get('details'))[:90]}）"

    smoke.check("受保护目标（127.0.0.1）不可封禁", _action_blocked_target)

    def _live_mode_gate() -> str:
        resp = client.post(
            "/api/v1/response/firewalls",
            headers=admin,
            json={
                "name": "smoke-live-fw",
                "vendor": "huawei_usg",
                "mode": "live",
                "base_url": "https://192.0.2.10",
                "username": "api",
                "password": "Smoke@2026!Pass",
            },
        )
        expect_error(resp, 409, "LIVE_MODE_DISABLED")
        return "创建 live 设备被拒：409 LIVE_MODE_DISABLED（默认关闭真实下发）"

    smoke.check("防火墙 live 模式门控（默认关闭）", _live_mode_gate)

    def _isolate_host_gate() -> str:
        device = S["firewall"]
        resp = client.post(
            "/api/v1/response/actions",
            headers=admin,
            json={
                "action_type": "isolate_host",
                "target_value": "10.10.1.21",
                "firewall_device_id": device["id"],
                "reason": "冒烟主机隔离门控",
            },
        )
        expect_error(resp, 409, "HOST_OPS_DISABLED")
        return "主机隔离被拒：409 HOST_OPS_DISABLED（未开启 NDR_HOST_OPS_ENABLED / host.ops_enabled）"

    smoke.check("主机隔离门控（默认关闭）", _isolate_host_gate)

    def _response_stats_logs() -> str:
        stats = expect_status(client.get("/api/v1/response/stats", headers=admin), 200)
        stats_body = jbody(stats)
        expect(isinstance(stats_body, dict) and len(stats_body) >= 1, "response/stats 为空")
        a1 = S.get("rolled_back_action_id")
        expect(a1 is not None, "缺少已回滚动作 id")
        logs_resp = expect_status(client.get(f"/api/v1/response/actions/{a1}/logs", headers=admin), 200)
        logs_body = jbody(logs_resp)
        logs = []
        if isinstance(logs_body, dict):
            for value in logs_body.values():
                if isinstance(value, list):
                    logs = value
                    break
        elif isinstance(logs_body, list):
            logs = logs_body
        expect(len(logs) >= 1, f"动作日志为空: {str(logs_body)[:160]}")
        return f"stats keys={list(stats_body)[:6]}；动作 id={a1} 执行日志 {len(logs)} 条"

    smoke.check("GET /response/stats 与动作执行日志", _response_stats_logs)

    # ======================================================================
    # 14. Notifications & broadcasts
    # ======================================================================
    smoke.section("14. 通知渠道与语音播报")

    def _channels() -> str:
        resp = expect_status(client.get("/api/v1/notifications/channels", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 2, f"channels={len(items)}")
        expect(all(not c.get("enabled") for c in items), "演示渠道应为禁用状态（避免外呼）")
        return f"{len(items)} 个渠道（均已禁用，无外呼）：{[c.get('name') for c in items][:3]}"

    smoke.check("GET /notifications/channels（演示渠道禁用）", _channels)

    def _routes() -> str:
        resp = expect_status(client.get("/api/v1/notifications/routes", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, f"routes={len(items)}")
        return f"{len(items)} 条通知路由"

    smoke.check("GET /notifications/routes", _routes)

    def _notif_misc() -> str:
        deliveries = expect_status(client.get("/api/v1/notifications/deliveries", headers=admin, params={"page_size": 20}), 200)
        d_body = jbody(deliveries)
        stats = expect_status(client.get("/api/v1/notifications/stats", headers=admin), 200)
        s_body = jbody(stats)
        expect(isinstance(s_body, dict) and len(s_body) >= 1, "notifications/stats 为空")
        return f"deliveries 可查询（keys={list(d_body)[:5]}）；stats keys={list(s_body)[:6]}"

    smoke.check("GET /notifications/deliveries 与 /stats", _notif_misc)

    def _broadcast_flow() -> str:
        queue = expect_status(client.get("/api/v1/broadcasts/queue", headers=admin), 200)
        q_body = jbody(queue)
        items = _list_from(q_body)
        pending = [b for b in items if b.get("status") in ("pending", "queued") and b.get("source") == "demo_seed"]
        expect(len(pending) >= 2, f"队列中 demo_seed 待播报={len(pending)}（items={len(items)}）")
        target = pending[0]
        queued = expect_status(client.post(f"/api/v1/broadcasts/{target['id']}/ack", headers=admin, json={"status": "queued"}), 200)
        qb = jbody(queued)
        qb = qb.get("broadcast") if isinstance(qb.get("broadcast"), dict) else qb
        expect(qb.get("status") == "queued", f"ack queued 后 status={qb.get('status')!r}")
        spoken = expect_status(
            client.post(f"/api/v1/broadcasts/{target['id']}/ack", headers=admin, json={"status": "spoken", "duration_seconds": 1.2}),
            200,
        )
        sb = jbody(spoken)
        sb = sb.get("broadcast") if isinstance(sb.get("broadcast"), dict) else sb
        expect(sb.get("status") == "spoken", f"ack spoken 后 status={sb.get('status')!r}")
        replay = expect_status(client.post(f"/api/v1/broadcasts/{target['id']}/replay", headers=admin, json={}), 201)
        rb = jbody(replay)
        rb = rb.get("broadcast") if isinstance(rb.get("broadcast"), dict) else rb
        expect(rb.get("id") != target["id"], "replay 应创建新播报")
        expect(rb.get("status") == "pending", f"replay 后 status={rb.get('status')!r}")
        other = pending[1]
        supp = expect_status(
            client.post(f"/api/v1/broadcasts/{other['id']}/suppress", headers=admin, json={"reason": "冒烟抑制"}),
            200,
        )
        sup_b = jbody(supp)
        sup_b = sup_b.get("broadcast") if isinstance(sup_b.get("broadcast"), dict) else sup_b
        expect(sup_b.get("status") == "suppressed", f"suppress 后 status={sup_b.get('status')!r}")
        S["broadcast"] = {"acked": target["id"], "replayed": rb.get("id"), "suppressed": other["id"]}
        return (
            f"队列 {len(items)} 条；播报 id={target['id']} ack queued→spoken(duration=1.2s)；"
            f"replay→新播报 id={rb.get('id')}；id={other['id']} suppress→suppressed"
        )

    smoke.check("播报队列幂等 ack（queued→spoken）、replay、suppress", _broadcast_flow)

    # ======================================================================
    # 15. System / network / audit
    # ======================================================================
    smoke.section("15. 系统设置、服务管理、网络（模拟）与审计")

    def _system_info() -> str:
        resp = expect_status(client.get("/api/v1/system/info", headers=admin), 200)
        body = jbody(resp)
        features = body.get("features") or {}
        expect(features.get("demo_mode") is True, f"features.demo_mode={features.get('demo_mode')!r}")
        expect(features.get("offline_signature_upgrade") is True, "offline_signature_upgrade 应为 true")
        expect(features.get("sandbox_dynamic") is False, "sandbox_dynamic 应为 false（不动态执行样本）")
        expect(features.get("live_response") is False, "live_response 应为 false（冒烟环境关闭）")
        expect(features.get("host_ops") is False, "host_ops 应为 false（冒烟环境关闭）")
        plat = body.get("platform") or {}
        expect(plat.get("is_linux") is False, f"platform.is_linux={plat.get('is_linux')!r}（本机为 Windows）")
        return (
            f"demo_mode=true，is_linux=false，offline_signature_upgrade=true，sandbox_dynamic=false，"
            f"live_response=false，host_ops=false，ai_enabled={features.get('ai_enabled')}"
        )

    smoke.check("GET /system/info（能力开关与安全边界）", _system_info)

    def _system_version() -> str:
        resp = expect_status(client.get("/api/v1/system/version", headers=admin), 200)
        body = jbody(resp)
        expect(bool(body.get("version")), "缺少 version")
        return f"version={body.get('version')}，name={body.get('name')}"

    smoke.check("GET /system/version", _system_version)

    def _settings() -> str:
        resp = expect_status(client.get("/api/v1/system/settings", headers=admin), 200)
        body = jbody(resp)
        items = body.get("items") or []
        expect(len(items) >= 40, f"settings items={len(items)}（期望>=40）")
        secret_items = [it for it in items if it.get("is_secret")]
        leaked = [it.get("key") for it in secret_items if it.get("value") is not None]
        expect(not leaked, f"secret 设置值泄漏: {leaked}")
        keys = {it.get("key") for it in items}
        expect("response.live_enabled" in keys and "host.ops_enabled" in keys, "缺少关键安全设置键")
        return f"{len(items)} 个设置项；secret 项 {len(secret_items)} 个且 value 均为 null；含 response.live_enabled / host.ops_enabled"

    smoke.check("GET /system/settings（设置注册表 + 敏感值脱敏）", _settings)

    def _services() -> str:
        resp = expect_status(client.get("/api/v1/system/services", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        names = [str(s.get("name")) for s in items]
        expect("ndr-api" in names, f"services={names}")
        plat = body.get("platform") or {}
        expect(plat.get("is_linux") is False, f"platform.is_linux={plat.get('is_linux')!r}")
        return f"服务 {len(items)} 个：{names}；platform.is_linux=false"

    smoke.check("GET /system/services", _services)

    def _service_restart_simulated() -> str:
        resp = client.post("/api/v1/system/services/ndr-api/restart", headers=admin, json={})
        expect(resp.status_code in (200, 202), f"HTTP {resp.status_code}: {resp.text[:240]}")
        body = jbody(resp)
        expect(body.get("simulated") is True, f"simulated={body.get('simulated')!r}")
        expect(body.get("executed") is False, f"executed={body.get('executed')!r}")
        return (
            f"非 Linux 模拟：HTTP {resp.status_code}，simulated=true，executed=false，"
            f"status={body.get('status')}（未真实重启服务）"
        )

    smoke.check("POST /system/services/ndr-api/restart（Windows 模拟，不真实执行）", _service_restart_simulated)

    def _host_reboot_gate() -> str:
        resp = client.post("/api/v1/system/host/reboot", headers=admin, json={"delay_seconds": 1})
        expect_error(resp, 409, "HOST_OPS_DISABLED")
        return "主机重启被拒：409 HOST_OPS_DISABLED（默认关闭特权操作）"

    smoke.check("POST /system/host/reboot 门控（默认关闭）", _host_reboot_gate)

    def _confirmation() -> str:
        resp = expect_status(
            client.post(
                "/api/v1/system/confirmations",
                headers=admin,
                json={"action": "network.apply", "target": "eth0", "purpose": "smoke"},
            ),
            201,
        )
        body = jbody(resp)
        token = body.get("token")
        expect(bool(token), f"缺少 token: {str(body)[:160]}")
        expect(body.get("action") == "network.apply" and body.get("target") == "eth0", "action/target 不一致")
        ttl = body.get("expires_in_seconds")
        expect(ttl is not None and int(ttl) <= 120, f"expires_in_seconds={ttl!r}")
        S["confirm_token"] = token
        return f"签发确认令牌成功：action=network.apply target=eth0，expires_in={ttl}s，token 前缀 {str(token)[:6]}…（单次有效）"

    smoke.check("POST /system/confirmations（高危操作确认令牌，TTL<=120s）", _confirmation)

    def _network_interfaces() -> str:
        resp = expect_status(client.get("/api/v1/network/interfaces", headers=admin), 200)
        body = jbody(resp)
        items = _list_from(body)
        expect(len(items) >= 1, "没有网卡")
        expect(body.get("simulated") is True, f"simulated={body.get('simulated')!r}（Windows 应模拟）")
        candidates = [i for i in items if i.get("role") == "capture"] or [i for i in items if i.get("name") not in ("lo", "eth0")] or items
        target = candidates[0]
        S["iface"] = target
        brief = [(i.get("name"), i.get("role"), i.get("ipv4_address")) for i in items][:4]
        return f"{len(items)} 块网卡（simulated=true）；样例：{brief}"

    smoke.check("GET /network/interfaces（非 Linux 模拟视图）", _network_interfaces)

    def _network_patch_metadata() -> str:
        iface = S.get("iface") or {"name": "eth0"}
        name = iface.get("name")
        resp = expect_status(
            client.patch(f"/api/v1/network/interfaces/{name}", headers=admin, json={"alias": "smoke-capture", "description": "smoke 冒烟元数据修改"}),
            200,
        )
        body = jbody(resp)
        updated = body.get("interface") if isinstance(body.get("interface"), dict) else body
        expect(updated.get("alias") == "smoke-capture", f"alias={updated.get('alias')!r}（body keys={list(body)[:10]}）")
        return f"PATCH /network/interfaces/{name} 仅修改元数据 alias=smoke-capture（不触碰系统网卡配置）"

    smoke.check("PATCH /network/interfaces/{name}（元数据修改，无特权副作用）", _network_patch_metadata)

    def _network_routes_dns() -> str:
        routes = expect_status(client.get("/api/v1/network/routes", headers=admin), 200)
        r_body = jbody(routes)
        r_items: list[Any] = []
        if isinstance(r_body, dict):
            for value in r_body.values():
                if isinstance(value, list):
                    r_items = value
                    break
        dns = expect_status(client.get("/api/v1/network/dns", headers=admin), 200)
        d_body = jbody(dns)
        expect("servers" in d_body and isinstance(d_body.get("servers"), list), f"dns 响应缺少 servers: {list(d_body)[:8]}")
        return f"routes 可读（{len(r_items)} 条）；dns servers={d_body.get('servers')} simulated={d_body.get('simulated')}"

    smoke.check("GET /network/routes 与 /network/dns", _network_routes_dns)

    def _network_l3_gate() -> str:
        iface = S.get("iface") or {"name": "eth0"}
        name = iface.get("name")
        resp = client.patch(
            f"/api/v1/network/interfaces/{name}",
            headers=admin,
            json={"mode": "static", "ipv4_address": "198.51.100.10", "prefix_len": 24, "gateway": "198.51.100.1"},
        )
        expect(resp.status_code in (200, 409, 422), f"HTTP {resp.status_code}: {resp.text[:200]}")
        body = jbody(resp)
        if resp.status_code == 200:
            expect(body.get("simulated") is True, f"非 Linux 修改 L3 必须标记 simulated=true（body keys={list(body)[:10]}）")
            return "非 Linux 下 PATCH L3 配置返回 200 simulated=true（写入配置视图，不真实改网卡）"
        return f"非 Linux 下 PATCH L3 配置返回 {resp.status_code}（需令牌/校验：{str(body)[:120]}）"

    smoke.check("PATCH /network/interfaces/{name}（L3 配置在非 Linux 仅模拟或需令牌）", _network_l3_gate)

    def _geoip_lookup() -> str:
        resp = client.get("/api/v1/system/geoip/lookup", headers=admin, params={"ip": "10.10.1.21"})
        expect_status(resp, 200)
        body = jbody(resp)
        return f"geoip lookup 200：{str(body)[:140]}"

    smoke.check("GET /system/geoip/lookup", _geoip_lookup)

    def _audit_logs() -> str:
        resp = expect_status(client.get("/api/v1/audit-logs", headers=admin, params={"page_size": 50}), 200)
        body = jbody(resp)
        items = _list_from(body)
        total = body.get("total", len(items)) if isinstance(body, dict) else len(items)
        expect(total >= 10, f"audit-logs total={total}（期望>=10，登录/改密/审批等写操作已入审计）")
        actions = sorted({str(a.get("action")) for a in items})
        return f"审计日志 total={total}；样例动作：{actions[:8]}"

    smoke.check("GET /audit-logs（认证/写操作审计已落库）", _audit_logs)


if __name__ == "__main__":
    raise SystemExit(main())
