#!/usr/bin/env bash
# 构建「溯澜 NDR」离线发布包（Linux / openEuler 24.03 LTS，x86_64 与 aarch64 双架构）
#
# 产出（默认输出到仓库根 releases/）：
#   sulan-ndr-<version>-linux-x86_64.zip        x86_64 离线 ZIP 包（含 frontend/dist、x86_64 wheelhouse）
#   sulan-ndr-<version>-linux-aarch64.zip       aarch64 离线 ZIP 包（含 frontend/dist、aarch64 wheelhouse）
#   sulan-ndr-<version>-offline-all.zip         合并离线 ZIP 包（同时含 x86_64 与 aarch64 wheelhouse，probe/ 子目录内嵌探针 ZIP 包）
#   sulan-probe-<version>-linux-x86_64.zip      独立探针安装 ZIP 包（x86_64；scripts/build-probe-release.sh 生成）
#   sulan-probe-<version>-linux-aarch64.zip     独立探针安装 ZIP 包（aarch64）
#   SHA256SUMS                                  以上文件的 SHA-256 清单
# 每个离线 ZIP 解压后顶层目录为 sulan-ndr-<version>/，内含 install.sh、VERSION、LICENSE（MPL-2.0）、RELEASE.json、backend/、
# frontend/dist/、deploy/（wheelhouse、Dockerfile、compose、migrate.py、backup.py、healthcheck.py 等）、scripts/、docs/、manuals/。
# 包名带版本号；RELEASE.json 记录 version / build / build_time / git_commit / license=MPL-2.0，安装后 /version、前端与安装清单一致。
#
# 用法：
#   bash scripts/build-release.sh [--arch all|x86_64|aarch64] [--out DIR] [--docker] [--build-id ID]
#   --docker：额外用本地 docker 构建镜像（按架构）并导出 deploy/images/sulan-ndr-<ver>-<arch>-image.tar 打进离线包；
#             无 docker 时给出警告并跳过（离线安装时将由目标机 docker build 或改用原生模式）。
# 注意：本脚本只打包源码 + 预构建前端 + Linux wheelhouse，可在 Windows（Git Bash/MSYS）或 Linux 上运行。
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$ROOT/.." && pwd)"
. "$ROOT/deploy/lib/common.sh"

OUT_DIR="$REPO_ROOT/releases"
ARCH_ARG="all"
DO_DOCKER=0
BUILD_ID_OVERRIDE="${NDR_BUILD:-}"
PYTHON_BIN="${PYTHON:-}"

usage() {
  sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --arch) [ "$#" -ge 2 ] || die "--arch 需要参数" 2; ARCH_ARG="$2"; shift ;;
    --arch=*) ARCH_ARG="${1#*=}" ;;
    --out) [ "$#" -ge 2 ] || die "--out 需要参数" 2; OUT_DIR="$2"; shift ;;
    --out=*) OUT_DIR="${1#*=}" ;;
    --docker) DO_DOCKER=1 ;;
    --build-id) [ "$#" -ge 2 ] || die "--build-id 需要参数" 2; BUILD_ID_OVERRIDE="$2"; shift ;;
    --build-id=*) BUILD_ID_OVERRIDE="${1#*=}" ;;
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

# ---- 构建机 Python（common.sh 内部部分函数调用 python3，这里保证 PATH 中有可用的 python3）----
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

# ---- 版本与构建信息 ----
[ -f "$ROOT/VERSION" ] || die "缺少 VERSION 文件: $ROOT/VERSION" 2
VERSION="$(tr -d ' \r\n' < "$ROOT/VERSION")"
printf '%s' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$' || die "VERSION 格式非法: $VERSION" 2
[ -f "$ROOT/LICENSE" ] || die "缺少 LICENSE 文件（MPL-2.0）: $ROOT/LICENSE" 2
BUILD_TIME="$(ndr_now_utc)"
GIT_COMMIT="${NDR_GIT_COMMIT:-$(git -C "$ROOT" rev-parse --short=7 HEAD 2>/dev/null || true)}"
[ -n "$GIT_COMMIT" ] || GIT_COMMIT="nogit"
BUILD_ID="${BUILD_ID_OVERRIDE:-${VERSION}.$(date -u +%Y%m%d%H%M%S).${GIT_COMMIT}}"
PKG_DIR="sulan-ndr-$VERSION"
STAGE_ROOT="$SHIM_DIR/stage"
mkdir -p "$STAGE_ROOT" "$OUT_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

# 清理输出目录中的旧版本 ZIP / 校验清单，避免换版本构建时旧产物混入发布目录
rm -f "$OUT_DIR"/sulan-ndr-*-linux-*.zip "$OUT_DIR"/sulan-ndr-*-offline-all.zip \
      "$OUT_DIR"/sulan-probe-*-linux-*.zip "$OUT_DIR"/SHA256SUMS

log_info "溯澜 NDR 离线包构建: version=$VERSION build=$BUILD_ID git=$GIT_COMMIT arch=$ARCH_ARG"

# ---- 构建前统一清理字节码缓存（仓库/后端/前端脚本目录，node_modules 除外）----
find "$ROOT" \( -path "$ROOT/frontend/node_modules" -o -path "$ROOT/.agent-teams" \) -prune -o -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
find "$ROOT" \( -path "$ROOT/frontend/node_modules" -o -path "$ROOT/.agent-teams" \) -prune -o -type f -name '*.pyc' -delete 2>/dev/null || true

assert_no_pyc() {
  local target="$1" label="$2" hits
  hits="$(find "$target" -type d -name '__pycache__' -o -type f -name '*.pyc' 2>/dev/null | head -5 || true)"
  if [ -n "$hits" ]; then
    die "$label 发现字节码残留，拒绝发布: $hits" 1
  fi
  log_ok "$label 零字节码（无 __pycache__/*.pyc）"
}

release_security_scan() {
  local target="$1" label="$2"
  "$PYTHON_BIN" "$ROOT/scripts/scan_release_security.py" --label "$label" "$target"
}

# ---- 发布源校验 ----
for f in backend/app/main.py backend/requirements.txt frontend/dist/index.html deploy/lib/common.sh deploy/systemd/sulan-ndr.service.in install.sh; do
  [ -e "$ROOT/$f" ] || die "仓库缺少必要文件: $f（前端请先 npm run build 生成 frontend/dist）" 2
done
for arch in $ARCHES; do
  wh="$ROOT/deploy/wheelhouse/$arch"
  if [ ! -d "$wh" ] || ! ls "$wh"/*.whl >/dev/null 2>&1; then
    die "缺少 $arch 的 Linux wheelhouse（$wh）。请先执行: bash scripts/build-wheelhouse.sh --arch $arch" 1
  fi
  bad="$(ls "$wh"/*.whl 2>/dev/null | grep -E '(win_amd64|win32|win_arm64|macosx)' || true)"
  if [ -n "$bad" ]; then
    die "$arch wheelhouse 含 Windows/macOS wheel（不能用于 Linux 目标机）: $bad" 1
  fi
  if ! ls "$wh"/*.whl 2>/dev/null | grep -Eq "(manylinux[^/ ]*_${arch}|-none-any)\.whl\$"; then
    die "$arch wheelhouse 中没有 manylinux_$arch（或 pure none-any）wheel: $wh" 1
  fi
  if [ -f "$wh/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
    ( cd "$wh" && sha256sum -c SHA256SUMS --quiet ) || die "$arch wheelhouse 的 SHA256SUMS 校验失败: $wh" 1
  fi
done

# ---- 公共载荷复制 ----
copy_common() {
  local dst="$1"
  mkdir -p "$dst/backend" "$dst/frontend" "$dst/deploy" "$dst/scripts" "$dst/docs"
  cp "$ROOT/install.sh" "$dst/install.sh"
  cp "$ROOT/VERSION" "$dst/VERSION"
  cp "$ROOT/LICENSE" "$dst/LICENSE"
  cp -R "$ROOT/backend/app" "$dst/backend/app"
  # 正式发布包不携带演示种子与合成 PCAP（release edition 禁止演示入口与演示数据）
  rm -rf "$dst/backend/app/seeds"
  rm -f "$dst/backend/app/domains/capture/demo_pcap.py"
  cp "$ROOT/backend/requirements.txt" "$dst/backend/requirements.txt"
  [ -f "$ROOT/backend/requirements.lock" ] && cp "$ROOT/backend/requirements.lock" "$dst/backend/requirements.lock"
  # 分布式探针（随包提供，安装后位于 current/backend/probe，供 systemd 模板/手工部署引用）
  if [ -d "$ROOT/backend/probe" ]; then cp -R "$ROOT/backend/probe" "$dst/backend/probe"; fi
  find "$dst/backend/app" "$dst/backend/probe" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$dst/backend/app" "$dst/backend/probe" -type f -name '*.pyc' -delete 2>/dev/null || true
  cp -R "$ROOT/frontend/dist" "$dst/frontend/dist"
  [ -f "$ROOT/frontend/nginx.conf" ] && cp "$ROOT/frontend/nginx.conf" "$dst/frontend/nginx.conf"
  ndr_inject_frontend_version "$dst/frontend/dist" "$VERSION" "$BUILD_ID"
  cp -R "$ROOT/deploy/lib" "$dst/deploy/lib"
  cp -R "$ROOT/deploy/systemd" "$dst/deploy/systemd"
  [ -f "$ROOT/deploy/offline_upgrade_helper.py" ] && cp "$ROOT/deploy/offline_upgrade_helper.py" "$dst/deploy/offline_upgrade_helper.py"
  local f
  for f in Dockerfile Dockerfile.dockerignore docker-compose.yml docker-compose.host.yml docker-entrypoint.sh healthcheck.py migrate.py backup.py; do
    if [ -f "$ROOT/deploy/$f" ]; then cp "$ROOT/deploy/$f" "$dst/deploy/$f"; fi
  done
  [ -f "$ROOT/deploy/README.md" ] && cp "$ROOT/deploy/README.md" "$dst/deploy/README.md"
  # 探针部署模板、独立探针安装器与部署模拟验证脚本（含 mockbin；不含任何证书/私钥/数据）
  if [ -d "$ROOT/deploy/probe" ]; then
    cp -R "$ROOT/deploy/probe" "$dst/deploy/probe"
    find "$dst/deploy/probe" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
    find "$dst/deploy/probe" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
  fi
  if [ -d "$ROOT/deploy/tests" ]; then
    cp -R "$ROOT/deploy/tests" "$dst/deploy/tests"
    # 不打包测试运行日志/临时隐藏文件与字节码（只保留验证脚本、mockbin 与探针）
    find "$dst/deploy/tests" -maxdepth 1 -type f -name '.*' -delete 2>/dev/null || true
    find "$dst/deploy/tests" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
    find "$dst/deploy/tests" -type f -name '*.pyc' -delete 2>/dev/null || true
  fi
  if [ -d "$ROOT/deploy/certs" ]; then
    mkdir -p "$dst/deploy/certs"
    if [ -f "$ROOT/deploy/certs/README.md" ]; then cp "$ROOT/deploy/certs/README.md" "$dst/deploy/certs/README.md"; fi
  fi
  if [ -d "$ROOT/deploy/wheelhouse" ]; then
    mkdir -p "$dst/deploy/wheelhouse"
    for f in README.md verify_wheelhouse.py; do
      if [ -f "$ROOT/deploy/wheelhouse/$f" ]; then cp "$ROOT/deploy/wheelhouse/$f" "$dst/deploy/wheelhouse/$f"; fi
    done
  fi
  for f in ARCHITECTURE.md BENCHMARK.md API.md DESIGN_SYSTEM.md OWNERSHIP.md DEPLOYMENT.md DEPLOYMENT_VERIFICATION.md OPERATIONS.md SECURITY_REPORT.md SECURITY_AUDIT.md ENV_AUDIT.md RELEASE_SECURITY_CHECK.md QA_REPORT.md SMOKE.md CONTRACT_CHANGES.md CODE_REVIEW.md UI_QA.md; do
    if [ -f "$ROOT/docs/$f" ]; then cp "$ROOT/docs/$f" "$dst/docs/$f"; fi
  done
  if [ -f "$ROOT/docs/TLS_DECRYPTION.md" ]; then cp "$ROOT/docs/TLS_DECRYPTION.md" "$dst/docs/TLS_DECRYPTION.md"; fi
  if [ -d "$ROOT/docs/modules" ]; then cp -R "$ROOT/docs/modules" "$dst/docs/modules"; fi
  # 中文用户手册（仓库根 manuals/，随发布包提供；只打包 Markdown，不打包截图资产）
  if [ -d "$REPO_ROOT/manuals" ]; then
    mkdir -p "$dst/manuals"
    for f in "$REPO_ROOT"/manuals/*.md; do
      if [ -f "$f" ]; then cp "$f" "$dst/manuals/"; fi
    done
  fi
  [ -f "$ROOT/README.md" ] && cp "$ROOT/README.md" "$dst/README.md"
  for f in ndrctl build-release.sh build-probe-release.sh build-wheelhouse.sh scan_release_security.py release_zip.py start-windows.bat stop-windows.bat; do
    if [ -f "$ROOT/scripts/$f" ]; then cp "$ROOT/scripts/$f" "$dst/scripts/$f"; fi
  done
  if [ -e "$dst/backend/app/seeds" ] || [ -e "$dst/backend/app/domains/capture/demo_pcap.py" ] || [ -e "$dst/scripts/seed_demo.py" ] || [ -e "$dst/scripts/smoke_backend.py" ]; then
    die "正式发布包仍包含演示模块/演示脚本，拒绝发布: $dst" 1
  fi
  find "$dst" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$dst" -type f -name '*.pyc' -delete 2>/dev/null || true
  assert_no_pyc "$dst" "打包暂存目录 $(basename "$dst")"
  [ -f "$dst/LICENSE" ] || die "打包暂存目录缺少 LICENSE: $dst" 1
  chmod 755 "$dst/install.sh" "$dst/deploy/docker-entrypoint.sh" "$dst/deploy/healthcheck.py" "$dst/deploy/migrate.py" "$dst/deploy/backup.py" "$dst/deploy/lib/pip_progress.py" "$dst/deploy/offline_upgrade_helper.py" "$dst/scripts/"*.sh "$dst/scripts/ndrctl" "$dst/scripts/"*.py "$dst/deploy/probe/run_probe.sh" "$dst/deploy/probe/probe_entry.py" "$dst/deploy/probe/install-probe.sh" "$dst/deploy/tests/verify_deploy.sh" "$dst/deploy/tests/"*.sh "$dst/deploy/tests/mockbin/"* 2>/dev/null || true
}

write_release_json() {
  local dst="$1" arch="$2"
  ndr_write_json "$dst/RELEASE.json" \
    "product=$NDR_PRODUCT" "version=$VERSION" "build=$BUILD_ID" "build_time=$BUILD_TIME" \
    "git_commit=$GIT_COMMIT" "arch=$arch" "release=sulan-ndr-$VERSION-linux-$arch" "created_at=$BUILD_TIME" \
    "package_format=1" "wheelhouse_arches=$arch" "edition=release" "license=MPL-2.0"
}

# ---- 可选：构建并导出容器镜像 ----
build_docker_image() {
  local arch="$1" dst="$2" img="sulan-ndr:$VERSION-$arch" tar_out
  if ! command -v docker >/dev/null 2>&1; then
    log_warn "未找到 docker，跳过镜像构建与导出（--docker）；离线包里将不含 deploy/images/*.tar"
    return 0
  fi
  if ! docker info >/dev/null 2>&1; then
    log_warn "docker 守护进程不可用，跳过镜像构建与导出（--docker）"
    return 0
  fi
  log_info "构建容器镜像（离线依赖，NDR_ARCH=$arch）: $img"
  if ! docker build -t "$img" --build-arg "NDR_ARCH=$arch" --build-arg "NDR_OFFLINE=1" --build-arg "NDR_VERSION=$VERSION" --build-arg "NDR_BUILD=$BUILD_ID" --build-arg "NDR_GIT_COMMIT=$GIT_COMMIT" -f "$ROOT/deploy/Dockerfile" "$ROOT"; then
    log_warn "docker build 失败（架构 $arch），跳过镜像导出；请检查基础镜像 python:3.11-slim-bookworm 是否可拉取 / 是否为对应 CPU 架构"
    return 0
  fi
  mkdir -p "$dst/deploy/images"
  tar_out="$dst/deploy/images/sulan-ndr-$VERSION-$arch-image.tar"
  if docker save -o "$tar_out" "$img"; then
    log_ok "镜像已导出: deploy/images/$(basename "$tar_out")（$img）"
  else
    log_warn "docker save 失败，跳过镜像导出"
    rm -f "$tar_out"
  fi
  return 0
}

# ---- 打包单个架构 ----
PACKAGES=()
for arch in $ARCHES; do
  log_info "== 组装 $arch 离线包 =="
  dst="$STAGE_ROOT/$PKG_DIR"
  rm -rf "$dst"
  copy_common "$dst"
  mkdir -p "$dst/deploy/wheelhouse"
  cp -R "$ROOT/deploy/wheelhouse/$arch" "$dst/deploy/wheelhouse/$arch"
  write_release_json "$dst" "$arch"
  if [ "$DO_DOCKER" = 1 ]; then build_docker_image "$arch" "$dst"; fi
  if ! release_security_scan "$dst" "staging-$arch"; then die "发布敏感扫描未通过，阻止产出（$arch 暂存目录）" 1; fi
  pkg="$OUT_DIR/sulan-ndr-$VERSION-linux-$arch.zip"
  log_info "打包 ZIP: $pkg"
  rm -f "$pkg"
  "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" pack "$STAGE_ROOT" "$PKG_DIR" "$pkg" >/dev/null
  if ! "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" has-pyc "$pkg" >/dev/null 2>&1; then
    rm -f "$pkg"
    die "发布包包含字节码缓存，拒绝发布: $pkg" 1
  fi
  if ! release_security_scan "$pkg" "archive-$arch"; then rm -f "$pkg"; die "发布敏感扫描未通过，已删除产物（$arch）" 1; fi
  PACKAGES+=("sulan-ndr-$VERSION-linux-$arch.zip")
done

# ---- 独立探针发布包（与中心包同构建号；offline-all 会内嵌到 probe/ 子目录）----
PROBE_PACKAGES=()
if [ -f "$ROOT/scripts/build-probe-release.sh" ]; then
  log_info "== 构建独立探针发布包（arch=$ARCH_ARG）=="
  bash "$ROOT/scripts/build-probe-release.sh" --arch "$ARCH_ARG" --out "$OUT_DIR" --no-checksum \
    --build-id "$BUILD_ID" --build-time "$BUILD_TIME" --git-commit "$GIT_COMMIT"
  for parm in $ARCHES; do
    PROBE_PACKAGES+=("sulan-probe-$VERSION-linux-$parm.zip")
    PACKAGES+=("sulan-probe-$VERSION-linux-$parm.zip")
  done
else
  die "缺少 scripts/build-probe-release.sh，无法构建独立探针发布包" 2
fi

# ---- 合并双架构离线包（仅 --arch all 时生成）----
if [ "$ARCH_ARG" = "all" ]; then
  log_info "== 组装合并双架构离线包（offline-all）=="
  dst="$STAGE_ROOT/$PKG_DIR"
  rm -rf "$dst"
  copy_common "$dst"
  mkdir -p "$dst/deploy/wheelhouse"
  for arch in x86_64 aarch64; do cp -R "$ROOT/deploy/wheelhouse/$arch" "$dst/deploy/wheelhouse/$arch"; done
  # 内嵌双架构探针安装包（位于解包目录 probe/，供目标机分发到探针主机）
  mkdir -p "$dst/probe"
  for parm in x86_64 aarch64; do cp "$OUT_DIR/sulan-probe-$VERSION-linux-$parm.zip" "$dst/probe/"; done
  ndr_write_json "$dst/RELEASE.json" \
    "product=$NDR_PRODUCT" "version=$VERSION" "build=$BUILD_ID" "build_time=$BUILD_TIME" "git_commit=$GIT_COMMIT" \
    "arch=all" "architectures=x86_64,aarch64" "release=sulan-ndr-$VERSION-offline-all" "created_at=$BUILD_TIME" \
    "package_format=1" "wheelhouse_arches=x86_64,aarch64" "edition=release" "license=MPL-2.0"
  if [ "$DO_DOCKER" = 1 ]; then
    for arch in x86_64 aarch64; do build_docker_image "$arch" "$dst"; done
  fi
  if ! release_security_scan "$dst" "staging-offline-all"; then die "发布敏感扫描未通过，阻止产出（offline-all 暂存目录）" 1; fi
  pkg="$OUT_DIR/sulan-ndr-$VERSION-offline-all.zip"
  log_info "打包 ZIP: $pkg"
  rm -f "$pkg"
  "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" pack "$STAGE_ROOT" "$PKG_DIR" "$pkg" >/dev/null
  if ! "$PYTHON_BIN" -B "$ROOT/scripts/release_zip.py" has-pyc "$pkg" >/dev/null 2>&1; then
    rm -f "$pkg"
    die "发布包包含字节码缓存，拒绝发布: $pkg" 1
  fi
  if ! release_security_scan "$pkg" "archive-offline-all"; then rm -f "$pkg"; die "发布敏感扫描未通过，已删除产物（offline-all）" 1; fi
  PACKAGES+=("sulan-ndr-$VERSION-offline-all.zip")
fi

# ---- 校验和 ----
if command -v sha256sum >/dev/null 2>&1; then
  ( cd "$OUT_DIR" && sha256sum "${PACKAGES[@]}" > SHA256SUMS )
  log_ok "SHA256SUMS 已生成: $OUT_DIR/SHA256SUMS"
else
  log_warn "未找到 sha256sum，跳过 SHA256SUMS 生成"
fi

log_ok "离线包构建完成（version=$VERSION build=$BUILD_ID git=$GIT_COMMIT）"
for p in "${PACKAGES[@]}"; do
  sz="$(wc -c < "$OUT_DIR/$p" 2>/dev/null | tr -d ' ' || echo '?')"
  log_info "  产物: $OUT_DIR/$p（$sz 字节）"
done
log_info "安装示例：解压 sulan-ndr-$VERSION-linux-<arch>.zip 后进入 sulan-ndr-$VERSION 目录执行 sudo bash install.sh install --offline --yes"
log_info "升级示例：sudo bash install.sh upgrade --bundle sulan-ndr-$VERSION-offline-all.zip --yes"
log_info "探针安装示例：解压 sulan-probe-$VERSION-linux-<arch>.zip 后执行 sudo ./install-probe.sh --center https://<中心>:9443 --token-file <令牌文件> --name <探针名> --interface <网卡>"
