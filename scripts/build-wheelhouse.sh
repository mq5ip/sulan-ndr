#!/usr/bin/env bash
# 重建 Linux manylinux 离线 wheelhouse（适用于 openEuler 24.03 LTS x86_64 / aarch64）
#
# 说明：
#   * 在联网的 Linux / Windows / macOS 上交叉下载目标为 CPython 3.11、manylinux（glibc >= 2.17）的 wheel；
#     下载的 wheel 可直接用于 Linux 目标机离线安装（--offline），Windows/macOS 平台 wheel 不会被选中。
#   * 需要本机有 Python（默认 python，>= 3.8 即可）与 pip；可用 PYTHON=/path/to/python 指定。
#   * 本脚本只下载 wheel（--only-binary=:all:），不会编译源码包；若某依赖缺目标平台 wheel，pip 会报错并列出。
#   * 下载后调用 deploy/wheelhouse/verify_wheelhouse.py 重新生成 MANIFEST.txt / SHA256SUMS 并校验。
#
# 用法：
#   bash scripts/build-wheelhouse.sh [--arch all|x86_64|aarch64] [--requirements FILE] [--dest DIR] [--python BIN] [--no-verify]
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
. "$ROOT/deploy/lib/common.sh"

ARCH_ARG="all"
REQ="$ROOT/backend/requirements.txt"
DEST="$ROOT/deploy/wheelhouse"
PYTHON_BIN="${PYTHON:-}"
NO_VERIFY=0
PYTHON_VERSION="3.11"

usage() {
  sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --arch) [ "$#" -ge 2 ] || die "--arch 需要参数" 2; ARCH_ARG="$2"; shift ;;
    --arch=*) ARCH_ARG="${1#*=}" ;;
    --requirements) [ "$#" -ge 2 ] || die "--requirements 需要参数" 2; REQ="$2"; shift ;;
    --requirements=*) REQ="${1#*=}" ;;
    --dest) [ "$#" -ge 2 ] || die "--dest 需要参数" 2; DEST="$2"; shift ;;
    --dest=*) DEST="${1#*=}" ;;
    --python) [ "$#" -ge 2 ] || die "--python 需要参数" 2; PYTHON_BIN="$2"; shift ;;
    --python=*) PYTHON_BIN="${1#*=}" ;;
    --no-verify) NO_VERIFY=1 ;;
    -h|--help) usage; exit 0 ;;
    *) die "未知参数: $1（--help 查看用法）" 2 ;;
  esac
  shift
done

case "$ARCH_ARG" in
  all) ARCHES="x86_64 aarch64" ;;
  x86_64|aarch64) ARCHES="$ARCH_ARG" ;;
  *) die "--arch 仅支持 all / x86_64 / aarch64（当前: $ARCH_ARG）" 2 ;;
esac

if [ -z "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3 2>/dev/null || command -v python 2>/dev/null || true)"
fi
[ -n "$PYTHON_BIN" ] || die "未找到 Python，请用 --python 指定（需要带 pip）" 1
"$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' || die "构建机 Python 需要 >= 3.8: $PYTHON_BIN" 1
"$PYTHON_BIN" -m pip --version >/dev/null 2>&1 || die "当前 Python 缺少 pip: $PYTHON_BIN -m pip --version 失败" 1
[ -f "$REQ" ] || die "requirements 文件不存在: $REQ" 2

log_info "构建机 Python: $PYTHON_BIN（$("$PYTHON_BIN" -c 'import sys; print(sys.version.split()[0])')）"
log_info "目标 wheel 平台: CPython $PYTHON_VERSION / manylinux2014 + manylinux_2_17 + manylinux_2_28（x86_64 与 aarch64）"
log_info "依赖清单: $REQ"
log_info "输出目录: $DEST"

mkdir -p "$DEST"

for arch in $ARCHES; do
  dest="$DEST/$arch"
  log_info "== 下载 $arch wheelhouse → $dest =="
  mkdir -p "$dest"
  rm -f "$dest"/*.whl "$dest/MANIFEST.txt" "$dest/SHA256SUMS"
  if ! "$PYTHON_BIN" -m pip download \
      --disable-pip-version-check --progress-bar off \
      --only-binary=:all: \
      --platform "manylinux2014_$arch" \
      --platform "manylinux_2_17_$arch" \
      --platform "manylinux_2_28_$arch" \
      --implementation cp \
      --python-version "$PYTHON_VERSION" \
      --dest "$dest" \
      -r "$REQ"; then
    log_error "【$arch】pip download 失败：请检查网络/PyPI 源，或确认所有直接/传递依赖都提供目标平台 wheel（见上方 pip 输出）"
    log_error "提示：可使用 -i https://mirrors.example/simple 或环境变量 PIP_INDEX_URL 指向内网镜像。"
    exit 1
  fi
  if ls "$dest"/*.whl >/dev/null 2>&1; then :; else
    log_error "【$arch】未下载到任何 wheel: $dest"
    exit 1
  fi
  bad="$(ls "$dest"/*.whl 2>/dev/null | grep -E '(win_amd64|win32|win_arm64|macosx)' || true)"
  if [ -n "$bad" ]; then
    log_error "【$arch】wheelhouse 混入非 Linux wheel（不可用于目标机）: $bad"
    exit 1
  fi
  n="$(ls -1 "$dest"/*.whl | wc -l | tr -d ' ')"
  log_ok "【$arch】已下载 $n 个 wheel"
done

if [ "$NO_VERIFY" = "1" ]; then
  log_warn "已跳过校验（--no-verify）；后续可手动执行: python3 deploy/wheelhouse/verify_wheelhouse.py"
  exit 0
fi

verify_script="$ROOT/deploy/wheelhouse/verify_wheelhouse.py"
if [ -f "$verify_script" ]; then
  if [ "$ARCH_ARG" = "all" ] || { "$PYTHON_BIN" "$verify_script" --requirements "$REQ" --no-write >/dev/null 2>&1; }; then
    if ! "$PYTHON_BIN" "$verify_script" --requirements "$REQ"; then
      log_error "wheelhouse 校验失败（详见上方输出）"
      exit 1
    fi
    log_ok "wheelhouse 校验通过，MANIFEST.txt / SHA256SUMS 已更新"
  else
    log_warn "仅重建了部分架构（$ARCH_ARG），verify_wheelhouse.py 需要 x86_64 与 aarch64 两套目录同时存在才能整体校验；已跳过全局校验。"
    log_warn "请在补齐两个架构后执行: python3 $verify_script"
  fi
else
  log_warn "未找到校验脚本 $verify_script，跳过校验"
fi

log_ok "wheelhouse 构建完成: $ARCH_ARG（目录: $DEST）"
log_info "提示：如需联网独立的校验摘要，可对每个架构目录执行：cd deploy/wheelhouse/<arch> && sha256sum -c SHA256SUMS"
