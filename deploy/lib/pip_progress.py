#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# 溯澜 NDR 在线 pip 安装进度包装器（仅标准库，Python 3.11+）。
# 用法:
#   python3 -B pip_progress.py --log <deploy.log> --requirements <requirements.txt> \
#       [--lock <requirements.lock>] [--tty auto|on|off] -- <pip 命令及参数...>
#
# 行为：
#   - 以子进程运行 pip，stdout/stderr 合并后按原始字节完整、仅一次写入 --log；
#   - 终端实时显示关键行（Collecting/Downloading/Using cached/Installing collected packages/
#     Successfully installed 及错误行）与确定性递增计数（已发现/已下载/已安装/当前包/阶段/耗时）；
#   - 非 TTY 时强制 pip --progress-bar off，避免回车控制序列；TTY 时启用 --progress-bar on，
#     但原始控制序列只进日志，终端只显示解析后的百分比与计数，不破坏排版；
#   - 保留并返回子进程真实退出码；进程无输出直接退出时也能正常结束；
#   - 不依赖第三方库，不写字节码（由调用方 -B / PYTHONDONTWRITEBYTECODE=1 保证）。

from __future__ import annotations

import argparse
import codecs
import os
import re
import shutil
import subprocess
import sys
import time
from typing import Optional

MAX_TERMINAL_LINE = 220
MAX_PENDING = 65536
ANSI_RE = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')
PERCENT_RE = re.compile(r'(\d{1,3})%')
ERROR_RE = re.compile(r'(?i)(^|\s|\[)(ERROR|FATAL)(\s|:)|Traceback \(most recent call last\)|No matching distribution|Could not find a version|Could not find a version that satisfies|ConnectionError|ReadTimeoutError|SSLError')
INSTALLED_RE = re.compile(r'^Successfully installed\s+(.+)$')
COLLECTING_RE = re.compile(r'^Collecting\s+(.+)$')
DOWNLOADING_RE = re.compile(r'^Downloading\s+(\S+)')
CACHED_RE = re.compile(r'^Using cached\s+(\S+)')
INSTALLING_RE = re.compile(r'^Installing collected packages:?\s*(.*)$')
WHEEL_NAME_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9_.]*?)[-_](?=\d)')
PKG_NAME_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9_.-]*?)(?:\[.*?\])?(?=$|[<>=!~;\s@])')


def _clean(text: str) -> str:
    text = ANSI_RE.sub('', text)
    text = ''.join(ch if (ch >= ' ' or ch == '\t') else ' ' for ch in text)
    return re.sub(r'[ \t]+', ' ', text).strip()


def _short(text: str, limit: int = MAX_TERMINAL_LINE) -> str:
    text = _clean(text)
    if len(text) > limit:
        return text[: limit - 1] + '…'
    return text


def _package_from_spec(spec: str) -> str:
    spec = _clean(spec)
    # 去掉 markers / 选项 / 直接 URL
    m = PKG_NAME_RE.match(spec)
    if m:
        return m.group(1)
    token = spec.split()[0] if spec.split() else ''
    token = token.rsplit('/', 1)[-1]
    return token or '?'


def _package_from_artifact(token: str) -> str:
    token = _clean(token).rstrip('/')
    token = token.rsplit('/', 1)[-1]
    token = token.split('#', 1)[0].split('?', 1)[0]
    m = WHEEL_NAME_RE.match(token)
    if m:
        return m.group(1)
    if token.endswith('.whl') and '-' in token:
        return token.split('-', 1)[0]
    return token or '?'


def _installed_packages(rest: str) -> list[str]:
    names: list[str] = []
    for token in _clean(rest).split():
        token = token.strip(',')
        if not token:
            continue
        # pip 形如 name-version；name 可含连字符，取第一个满足 “name-版本” 的形式
        if '-' in token:
            name = token.rsplit('-', 1)[0]
        else:
            name = token
        if name:
            names.append(name)
    return names


def count_requirements(path: Optional[str]) -> int:
    if not path or not os.path.isfile(path):
        return 0
    n = 0
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith('#') or line.startswith('-'):
                    continue
                # 允许行内注释
                line = line.split('#', 1)[0].strip()
                if not line:
                    continue
                n += 1
    except OSError:
        return 0
    return n


def count_lock(path: Optional[str]) -> int:
    if not path or not os.path.isfile(path):
        return 0
    n = 0
    pat = re.compile(r'^[A-Za-z0-9_.-]+==[^=]')
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
            for raw in fh:
                if pat.match(raw.strip()):
                    n += 1
    except OSError:
        return 0
    return n


class ProgressState:
    def __init__(self, log_path: str, requirements: str, lock: str, tty_mode: str, is_tty: bool) -> None:
        self.log_path = log_path
        self.req_total = count_requirements(requirements)
        self.lock_total = count_lock(lock)
        self.tty_mode = tty_mode
        self.is_tty = is_tty
        self.discovered: set[str] = set()
        self.downloaded: set[str] = set()
        self.installed: set[str] = set()
        self.installing: set[str] = set()
        self.packages_set: set[str] = set()
        self.current = '-'
        self.stage = '解析依赖'
        self.started = time.monotonic()
        self.last_percent: Optional[int] = None
        self.last_bar_percent: int = -1
        self.error_lines: list[str] = []
        self.event_lines = 0
        self.any_output = False
        self.terminal_broken = False
        self.log_failed = False

    def elapsed(self) -> int:
        return int(max(0.0, time.monotonic() - self.started))

    def emit(self, text: str, err: bool = False) -> None:
        stream = sys.stderr if err else sys.stdout
        if self.terminal_broken:
            return
        try:
            stream.write(text + '\n')
            stream.flush()
        except (BrokenPipeError, OSError):
            # 终端关闭/管道断开不应影响安装与日志完整性
            self.terminal_broken = True

    def status_line(self, extra: str = '') -> str:
        parts = [
            f'阶段={self.stage}',
            f'已发现={len(self.discovered)}',
            f'已下载={len(self.downloaded)}',
            f'已安装={len(self.installed)}',
            f'当前={self.current}',
            f'耗时={self.elapsed()}s',
        ]
        if extra:
            parts.append(extra)
        return '[pip 进度] ' + ' '.join(parts)

    def emit_status(self, extra: str = '') -> None:
        self.emit('  ' + self.status_line(extra))

    def emit_key(self, text: str) -> None:
        self.event_lines += 1
        self.emit('  [pip] ' + _short(text))

    def set_stage(self, stage: str) -> None:
        self.stage = stage

    def emit_plan(self) -> None:
        lock_note = f'requirements.lock 固定版本 {self.lock_total} 个' if self.lock_total else '未提供 requirements.lock'
        self.emit(f'[pip 进度] 开始: requirements.txt 有效依赖行 {self.req_total} 个；{lock_note}；pip 将按实际解析安装，不虚报百分比')
        self.emit(
            '[pip 进度] 终端仅实时显示关键输出行与确定性计数（已发现/已下载/已安装/当前包/阶段/耗时）；'
            '完整 stdout+stderr 原始输出唯一写入部署日志' + (f': {self.log_path}' if self.log_path else '（未启用）')
        )
        self.emit_status()

    def handle_line(self, raw: str) -> None:
        text = _clean(raw)
        if not text:
            return
        self.any_output = True
        # 纯进度条片段（pip 原生进度条，出现在 CR 分段中）：只解析百分比，不打印原始控制字符
        m = PERCENT_RE.search(text)
        if m and any(ch in raw for ch in ('━', '█', '░', '▏', '▎', '▍', '▌', '▋', '▊', '▉', 'eta', 'ETA')):
            pct = min(100, max(0, int(m.group(1))))
            self.last_percent = pct
            if pct >= self.last_bar_percent + 20 or pct == 100:
                self.last_bar_percent = pct
                self.emit_status(f'下载进度={pct}%')
            return

        col = COLLECTING_RE.match(text)
        if col:
            pkg = _package_from_spec(col.group(1))
            self.discovered.add(pkg.lower())
            self.current = pkg
            if self.stage == '解析依赖':
                self.set_stage('解析依赖')
            self.emit_key(text)
            self.emit_status()
            return

        dl = DOWNLOADING_RE.match(text)
        if dl:
            art = dl.group(1)
            pkg = _package_from_artifact(art)
            self.downloaded.add(art.lower())
            self.current = pkg
            if self.stage in ('解析依赖', '下载依赖'):
                self.set_stage('下载依赖')
            self.emit_key(text)
            self.emit_status()
            return

        cached = CACHED_RE.match(text)
        if cached:
            art = cached.group(1)
            pkg = _package_from_artifact(art)
            self.downloaded.add(art.lower())
            self.current = pkg
            if self.stage in ('解析依赖', '下载依赖'):
                self.set_stage('下载依赖')
            self.emit_key(text)
            self.emit_status()
            return

        inst = INSTALLING_RE.match(text)
        if inst:
            self.set_stage('安装依赖')
            names = [x.strip() for x in _clean(inst.group(1)).split(',') if x.strip()]
            if names:
                self.installing.update(x.lower() for x in names)
                self.current = names[0]
            self.emit_key(text)
            self.emit_status()
            return

        succ = INSTALLED_RE.match(text)
        if succ:
            names = _installed_packages(succ.group(1))
            self.installed.update(x.lower() for x in names)
            if names:
                self.current = names[0]
            self.set_stage('安装完成')
            self.emit_key(text)
            self.emit_status()
            return

        if ERROR_RE.search(text):
            if text not in self.error_lines:
                self.error_lines.append(text)
            self.emit_key(text)
            return

        # 其他行只写入日志，不刷屏；但标记有输出，最终摘要显示已安装计数
        self.set_stage(self.stage)

    def finish(self, rc: int) -> None:
        if rc == 0:
            self.stage = '安装完成'
            extra = '（pip 无输出）' if not self.any_output else ''
            self.emit(f'[pip 完成] 依赖安装成功（退出码 0，已发现 {len(self.discovered)}，已下载 {len(self.downloaded)}，已安装 {len(self.installed)}，耗时 {self.elapsed()}s{extra}）')
        else:
            self.stage = '失败'
            self.emit('  ' + self.status_line(f'退出码={rc}'), err=True)
            self.emit(f'[pip 失败] pip 退出码 {rc}（已发现 {len(self.discovered)}，已下载 {len(self.downloaded)}，已安装 {len(self.installed)}，耗时 {self.elapsed()}s）', err=True)
            if self.log_path:
                self.emit(f'[pip 提示] 完整 pip 输出已写入部署日志: {self.log_path}', err=True)


def _consume_segments(buf: str, state: ProgressState, final: bool = False) -> str:
    while True:
        i_n = buf.find('\n')
        i_r = buf.find('\r')
        if i_n == -1 and i_r == -1:
            break
        if i_r != -1 and (i_n == -1 or i_r < i_n):
            seg = buf[:i_r]
            rest = buf[i_r + 1 :]
            if rest.startswith('\n'):
                rest = rest[1:]
            state.handle_line(seg)
            buf = rest
        else:
            seg = buf[:i_n]
            buf = buf[i_n + 1 :]
            state.handle_line(seg)
    if len(buf) > MAX_PENDING:
        state.handle_line(buf)
        buf = ''
    if final and buf:
        state.handle_line(buf)
        buf = ''
    return buf


def _prepare_command(cmd: list[str], state: ProgressState) -> list[str]:
    if not cmd:
        return cmd
    # 仅当目标是 `python -m pip install ...` 且调用方未显式指定进度条开关时追加
    is_pip_install = any(cmd[i] == '-m' and i + 1 < len(cmd) and cmd[i + 1] == 'pip' for i in range(len(cmd))) and 'install' in cmd
    if not is_pip_install:
        return cmd
    if any(a == '--progress-bar' or a.startswith('--progress-bar=') for a in cmd):
        return cmd
    if state.is_tty:
        return cmd + ['--progress-bar', 'on']
    return cmd + ['--progress-bar', 'off']


def _adapt_command_for_platform(cmd: list[str]) -> list[str]:
    # Windows 测试/开发环境：mock venv 的 python 是带 shebang 的脚本，原生 CreateProcess 无法直接执行
    # （WinError 193）。在 Windows 上遇到 shebang 脚本时通过对应解释器（如 bash）执行；目标 Linux 的 venv
    # python 是可执行文件，不走此分支，行为不变。
    if os.name != 'nt' or not cmd:
        return cmd
    try:
        path = cmd[0]
        if not os.path.isfile(path):
            return cmd
        with open(path, 'rb') as fh:
            if fh.read(2) != b'#!':
                return cmd
            fh.seek(0)
            line = fh.readline(200).decode('utf-8', 'replace').strip()
        parts = line[2:].strip().split()
        if not parts:
            return cmd
        if os.path.basename(parts[0]) == 'env' and len(parts) > 1:
            interp = parts[1]
        else:
            interp = os.path.basename(parts[0])
        exe = shutil.which(interp)
        if interp.lower() in ('bash', 'sh') and exe:
            return [exe, path] + list(cmd[1:])
    except OSError:
        return cmd
    return cmd


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description='Sulan NDR online pip progress wrapper')
    parser.add_argument('--log', default='', help='部署日志路径（完整 pip 原始输出追加写入）')
    parser.add_argument('--requirements', default='', help='requirements.txt 路径（仅用于显示目标数量）')
    parser.add_argument('--lock', default='', help='requirements.lock 路径（仅用于显示固定版本数量）')
    parser.add_argument('--tty', choices=['auto', 'on', 'off'], default='auto', help='是否按 TTY 启用 pip 原生进度条')
    parser.add_argument('cmd', nargs=argparse.REMAINDER, help='-- 之后的 pip 命令')
    ns = parser.parse_args(argv)
    # 统一终端输出为 UTF-8，避免 Windows/非 UTF-8 locale 下中文进度行乱码（日志写入原始字节不受影响）
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding='utf-8', errors='replace')
        except Exception:
            pass
    cmd = list(ns.cmd)
    if cmd and cmd[0] == '--':
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write('[pip 失败] 未提供要运行的命令（用法: ... -- <pip 命令>）\n')
        return 2

    if ns.tty == 'on':
        is_tty = True
    elif ns.tty == 'off':
        is_tty = False
    else:
        try:
            is_tty = bool(sys.stdout.isatty())
        except Exception:
            is_tty = False

    state = ProgressState(ns.log, ns.requirements, ns.lock, ns.tty, is_tty)
    state.emit_plan()

    log_fp = None
    if ns.log:
        try:
            log_dir = os.path.dirname(os.path.abspath(ns.log))
            if log_dir and not os.path.isdir(log_dir):
                os.makedirs(log_dir, exist_ok=True)
            log_fp = open(ns.log, 'ab', buffering=0)
        except OSError as exc:
            state.log_failed = True
            state.emit(f'[pip 警告] 无法写入部署日志 {ns.log}: {exc}；继续实时显示进度', err=True)
            log_fp = None

    cmd = _prepare_command(cmd, state)
    cmd = _adapt_command_for_platform(cmd)
    env = os.environ.copy()
    env.setdefault('PYTHONUNBUFFERED', '1')
    env.setdefault('PYTHONDONTWRITEBYTECODE', '1')

    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0, env=env)
    except FileNotFoundError:
        if log_fp:
            try:
                log_fp.write(('ERROR: command not found: ' + cmd[0] + '\n').encode('utf-8', 'replace'))
            except OSError:
                pass
        state.emit(f'[pip 失败] 找不到命令: {cmd[0]}', err=True)
        if log_fp:
            try:
                log_fp.close()
            except OSError:
                pass
        return 127
    except OSError as exc:
        if log_fp:
            try:
                log_fp.write((f'ERROR: failed to start {cmd[0]}: {exc}\n').encode('utf-8', 'replace'))
            except OSError:
                pass
        state.emit(f'[pip 失败] 无法启动 {cmd[0]}: {exc}', err=True)
        if log_fp:
            try:
                log_fp.close()
            except OSError:
                pass
        return 126

    rc = 1
    decoder = codecs.getincrementaldecoder('utf-8')('replace')
    pending = ''
    try:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        while True:
            try:
                chunk = os.read(fd, 4096)
            except InterruptedError:
                continue
            except OSError:
                break
            if not chunk:
                break
            # 完整原始字节只写一次到部署日志（不经过终端过滤，保留 stdout+stderr 全部内容）
            if log_fp is not None:
                try:
                    log_fp.write(chunk)
                except OSError:
                    state.log_failed = True
                    try:
                        log_fp.close()
                    except OSError:
                        pass
                    log_fp = None
            text = decoder.decode(chunk)
            pending = _consume_segments(pending + text, state)
        pending += decoder.decode(b'', final=True)
        pending = _consume_segments(pending, state, final=True)
    except KeyboardInterrupt:
        try:
            proc.interrupt()
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
        rc = 130
    finally:
        try:
            # 若循环被异常中断仍需回收子进程
            if proc.poll() is None:
                rc = proc.wait()
            else:
                rc = proc.returncode if rc == 1 else rc
        except Exception:
            pass
        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass
        if log_fp is not None:
            try:
                log_fp.close()
            except OSError:
                pass

    if rc is None:
        rc = 1
    if rc < 0:
        rc = 128 + (-rc)
    state.finish(rc)
    return rc & 0xFF if rc > 255 else rc


if __name__ == '__main__':
    sys.exit(main())
