#!/usr/bin/env bash
# 构建「溯澜 NDR」独立探针发布包（Linux / openEuler 24.03 LTS，x86_64 与 aarch64）
#
# 产出（默认输出到仓库根 releases/ 或 --out 指定目录）：
#   sulan-probe-<version>-linux-x86_64.zip
#   sulan-probe-<version>-linux-aarch64.zip
# 每个 ZIP 解压后顶层目录 sulan-probe-<version>/，内含 install-probe.sh、README.md、VERSION、LICENSE（MPL-2.0）、
# RELEASE.json、requirements.txt/lock、backend/app、backend/probe、deploy/probe/ 与
# wheelhouse/<arch>/（离线依赖，Python 3.11 cp311）。包内零 __pycache__/*.pyc。
#
# 用法：
#   bash scripts/build-probe-release.sh [--arch all|x86_64|aarch64] [--out DIR] [--no-checksum]
#        [--build-id ID] [--build-time TIME] [--git-commit SHA]
# 通常由 scripts/build-release.sh 调用（传入同一 build id，--no-checksum），探针包同时嵌入
# 合并离线包的 probe/ 子目录并由中心 SHA256SUMS 统一校验。
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
. "$ROOT/deploy/lib/common.sh"

OUT_DIR="$REPO_ROOT/releases"
ARCH_ARG="all"
DO_CHECKSUM=1
BUILD_ID_OVERRIDE="${NDR_BUILD:-}"
BUILD_TIME_OVERRIDE=""
GIT_COMMIT_OVERRIDE=""
PYTHON_BIN="${PYTHON:-}"

usage() {
  sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --arch) [ "$#" -ge 2 ] || die "--arch 需要参数" 2; ARCH_ARG="$2"; shift ;;
    --arch=*) ARCH_ARG="${1#*=}" ;;
    --out) [ "$#" -ge 2 ] || die "--out 需要参数" 2; OUT_DIR="$2"; shift ;;
    --out=*) OUT_DIR="${1#*=}" ;;
    --no-checksum) DO_CHECKSUM=0 ;;
    --build-id) [ "$#" -ge 2 ] || die "--build-id 需要参数" 2; BUILD_ID_OVERRIDE="$2"; shift ;;
    --build-id=*) BUILD_ID_OVERRIDE="${1#*=}" ;;
    --build-time) [ "$#" -ge 2 ] || die "--build-time 需要参数" 2; BUILD_TIME_OVERRIDE="$2"; shift ;;
    --build-time=*) BUILD_TIME_OVERRIDE="${1#*=}" ;;
    --git-commit) [ "$#" -ge 2 ] || die "--git-commit 需要参数" 2; GIT_COMMIT_OVERRIDE="$2"; shift ;;
    --git-commit=*) GIT_COMMIT_OVERRIDE="${1#*=}" ;;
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
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
      PYTHON_BIN="$(command -v "$cand")"
      break
    fi
  done
fi
if [ -z "$PYTHON_BIN" ] || ! "$PYTHON_BIN" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; then
  die "未找到可用的 Python（>= 3.8）；请安装 Python 或通过 PYTHON=/path/to/python 指定" 2
fi
SHIM_DIR="$(mktemp -d)"
trap 'rm -rf "$SHIM_DIR"' EXIT
printf '#!/usr/bin/env bash\nexec "%s" "$@"\n' "$PYTHON_BIN" > "$SHIM_DIR/python3"
chmod +x "$SHIM_DIR/python3" 2>/dev/null || true
PATH="$SHIM_DIR:$PATH"
export PATH

[ -f "$ROOT/VERSION" ] || die "缺少 VERSION 文件: $ROOT/VERSION" 2
VERSION="$(tr -d ' \r\n' < "$ROOT/VERSION")"
printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$' || die "VERSION 格式非法: $VERSION" 2
[ -f "$ROOT/LICENSE" ] || die "缺少 LICENSE 文件（MPL-2.0）: $ROOT/LICENSE" 2
BUILD_TIME="${BUILD_TIME_OVERRIDE:-$(ndr_now_utc)}"
GIT_COMMIT="${GIT_COMMIT_OVERRIDE:-${NDR_GIT_COMMIT:-$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || true)}}"
[ -n "$GIT_COMMIT" ] || GIT_COMMIT="nogit"
BUILD_ID="${BUILD_ID_OVERRIDE:-${VERSION}.$(date -u +%Y%m%d%H%M%S).${GIT_COMMIT}}"
PKG_DIR="sulan-probe-$VERSION"
STAGE_ROOT="$SHIM_DIR/stage"
mkdir -p "$STAGE_ROOT" "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

log_info "溯澜 NDR 探针包构建: version=$VERSION build=$BUILD_ID git=$GIT_COMMIT arch=$ARCH_ARG"

# 清理源树字节码（与中心构建一致；排除 frontend/node_modules 与 .agent-teams）
find "$ROOT" \( -path "$ROOT/frontend/node_modules" -o -path "$ROOT/.agent-teams" \) -prune -o -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$ROOT" \( -path "$ROOT/frontend/node_modules" -o -path "$ROOT/.agent-teams" \) -prune -o -type f -name '*.pyc' -delete 2>/dev/null || true

assert_no_pyc() {
  local target="$1" label="$2" hits
  hits="$(find "$target" \( -type d -name '__pycache__' -o -type f -name '*.pyc' -o -type f -name '*.pyo' \) 2>/dev/null | head -5 || true)"
  if [ -n "$hits" ]; then die "$label 发现字节码残留，拒绝发布: $hits" 1; fi
  log_ok "$label 零字节码（无 __pycache__/*.pyc）"
}

release_security_scan() {
  local target="$1" label="$2"
  "$PYTHON_BIN" "$ROOT/scripts/scan_release_security.py" --label "$label" "$target"
}

for f in backend/app/main.py backend/probe/__main__.py backend/requirements.txt backend/requirements.lock deploy/probe/install-probe.sh deploy/probe/probe_entry.py deploy/probe/run_probe.sh deploy/probe/sulan-probe.service.in deploy/probe/README.md; do
  [ -e "$ROOT/$f" ] || die "仓库缺少必要文件: $f" 2
done
for arch in $ARCHES; do
  wh="$ROOT/deploy/wheelhouse/$arch"
  if [ ! -d "$wh" ] || ! ls "$wh"/*.whl >/dev/null 2>&1; then
    die "缺少 $arch 的 Linux wheelhouse（$wh）。请先执行: bash scripts/build-wheelhouse.sh --arch $arch" 1
  fi
  bad="$(ls "$wh"/*.whl 2>/dev/null | grep -E '(win_amd64|win32|win_arm64|macosx)' || true)"
  if [ -n "$bad" ]; then die "$arch wheelhouse 含 Windows/macOS wheel: $bad" 1; fi
  if ! ls "$wh"/*.whl 2>/dev/null | grep -Eq "(manylinux[^/ ]*_${arch}|-none-any)\.whl\$"; then
    die "$arch wheelhouse 中没有 manylinux_$arch（或 pure none-any）wheel: $wh" 1
  fi
  if [ -f "$wh/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
    ( cd "$wh" && sha256sum -c SHA256SUMS --quiet ) || die "$arch wheelhouse 的 SHA256SUMS 校验失败: $wh" 1
  fi
done

PACKAGES=()
for arch in $ARCHES; do
  log_info "== 组装 $arch 探针包 =="
  dst="$STAGE_ROOT/$PKG_DIR"
  rm -rf "$dst"
  mkdir -p "$dst/backend" "$dst/deploy/probe" "$dst/wheelhouse"
  cp "$ROOT/VERSION" "$dst/VERSION"
  cp "$ROOT/LICENSE" "$dst/LICENSE"
  cp "$ROOT/backend/requirements.txt" "$dst/requirements.txt"
  cp "$ROOT/backend/requirements.lock" "$dst/requirements.lock"
  # 安装器校验与发布包内审阅同时要求 backend/ 下存在依赖清单（包根副本供安装 staging 使用）
  cp "$ROOT/backend/requirements.txt" "$dst/backend/requirements.txt"
  cp "$ROOT/backend/requirements.lock" "$dst/backend/requirements.lock"
  cp -R "$ROOT/backend/app" "$dst/backend/app"
  # 正式探针包不携带演示种子与合成 PCAP
  rm -rf "$dst/backend/app/seeds"
  rm -f "$dst/backend/app/domains/capture/demo_pcap.py"
  if [ -e "$dst/backend/app/seeds" ] || [ -e "$dst/backend/app/domains/capture/demo_pcap.py" ]; then
    die "探针发布包仍包含演示模块，拒绝发布: $dst" 1
  fi
  cp -R "$ROOT/backend/probe" "$dst/backend/probe"
  cp -R "$ROOT/deploy/probe/." "$dst/deploy/probe/"
  cp "$ROOT/deploy/probe/README.md" "$dst/README.md"
  cp "$ROOT/deploy/probe/install-probe.sh" "$dst/install-probe.sh"
  cp -R "$ROOT/deploy/wheelhouse/$arch" "$dst/wheelhouse/$arch"
  find "$dst" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$dst" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
  chmod 755 "$dst/install-probe.sh" "$dst/deploy/probe/install-probe.sh" "$dst/deploy/probe/run_probe.sh" "$dst/deploy/probe/probe_entry.py" 2>/dev/null || true
  ndr_write_json "$dst/RELEASE.json" \
    "product=Sulan NDR Probe" "component=probe" "version=$VERSION" "build=$BUILD_ID" "build_time=$BUILD_TIME" \
    "git_commit=$GIT_COMMIT" "arch=$arch" "release=sulan-probe-$VERSION-linux-$arch" "created_at=$BUILD_TIME" \
    "package_format=1" "package_type=probe" "wheelhouse_arches=$arch" "edition=release" "license=MPL-2.0"
  assert_no_pyc "$dst" "探针暂存目录 $arch"
  [ -f "$dst/LICENSE" ] || die "探针暂存目录缺少 LICENSE: $dst" 1
  if command -v grep >/dev/null 2>&1; then
    old_token="tian""jian"
    old_hits="$(grep -R -I -i -l "$old_token" "$dst" 2>/dev/null | head -3 || true)"
    if [ -n "$old_hits" ]; then die "探针包发现旧品牌残留，拒绝发布: $old_hits" 1; fi
  fi
  if ! release_security_scan "$dst" "probe-staging-$arch"; then die "探针发布敏感扫描未通过，阻止产出（$arch）" 1; fi
  pkg="$OUT_DIR/sulan-probe-$VERSION-linux-$arch.zip"
  log_info "打包 ZIP: $pkg"
  rm -f "$pkg"
  "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" pack "$STAGE_ROOT" "$PKG_DIR" "$pkg" >/dev/null
  if ! "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" has-pyc "$pkg" >/dev/null 2>&1; then
    rm -f "$pkg"
    die "探针包包含字节码缓存，拒绝发布: $pkg" 1
  fi
  if ! release_security_scan "$pkg" "probe-archive-$arch"; then rm -f "$pkg"; die "探针归档发布敏感扫描未通过，已删除产物（$arch）" 1; fi
  PACKAGES+=("sulan-probe-$VERSION-linux-$arch.zip")
done

if [ "$DO_CHECKSUM" = 1 ] && command -v sha256sum >/dev/null 2>&1; then
  ( cd "$OUT_DIR" && sha256sum "${PACKAGES[@]}" > SHA256SUMS )
  log_ok "探针包 SHA256SUMS 已生成: $OUT_DIR/SHA256SUMS"
fi

log_ok "探针包构建完成（version=$VERSION build=$BUILD_ID git=$GIT_COMMIT）"
for p in "${PACKAGES[@]}"; do
  sz="$(wc -c < "$OUT_DIR/$p" 2>/dev/null | tr -d ' ' || echo '?')"
  log_info "  产物: $OUT_DIR/$p（$sz 字节）"
done
