#!/usr/bin/env bash
# 溯澜 NDR 一键部署入口（install / upgrade / uninstall / status / restart / backup / restore / doctor）
# 支持：openEuler 24.03 LTS（x86_64 / aarch64）、原生 systemd 模式（默认）与 Docker 模式、在线与离线安装。
# 运行 install.sh --help 查看完整用法；详细说明见 docs/DEPLOYMENT.md。
set -euo pipefail
export PYTHONDONTWRITEBYTECODE=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# ---- 先加载公共函数库（--help 之外的所有分支都依赖）----
_NDR_COMMON_FILE=""
for _cand in "$SCRIPT_DIR/deploy/lib/common.sh" "$SCRIPT_DIR/current/deploy/lib/common.sh"; do
  if [ -f "$_cand" ]; then _NDR_COMMON_FILE="$_cand"; break; fi
done
if [ -z "$_NDR_COMMON_FILE" ]; then
  echo "[ERROR] 找不到 deploy/lib/common.sh（脚本目录: $SCRIPT_DIR）；请使用完整安装包或仓库目录运行 install.sh" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$_NDR_COMMON_FILE"

usage() {
  cat <<'EOF'
溯澜 NDR（Sulan NDR）一键部署脚本

用法：
  bash install.sh <子命令> [选项]

子命令：
  install     全新安装（默认原生 systemd 模式；已安装时按幂等重装/升级处理，保留数据/证书/密钥/管理员密码）
  upgrade     原地升级到新版本（自动备份 → 替换代码/前端 → 数据库兼容迁移 → 健康检查；失败自动回滚旧版本）
  uninstall   停止并移除服务与程序；默认保留数据、证书与备份；--purge 需确认后彻底删除数据/证书/备份/用户
  status      显示安装清单、服务与容器状态、/version 与一致性
  restart     重启服务并做健康检查
  backup      创建备份（PostgreSQL 自定义 dump + data/ + certs/，默认排除 data/pcap；旧 SQLite 实例保留历史热备）到 <安装目录>/backups/
  restore     从备份恢复：restore <备份文件.tar.gz> 或 restore --latest（恢复前自动做安全备份，失败自动回退；排除 PCAP 的备份保留当前 data/pcap）
  doctor      部署体检：系统/架构/虚拟环境/清单/版本一致性/证书/密钥/权限/健康/磁盘/wheelhouse

常用选项：
  --mode native|docker   部署模式（默认 native）；--docker 等价 --mode docker；--native 等价 --mode native
  --offline              离线安装/升级：只使用 Linux manylinux wheelhouse 与本地数据库包，不访问网络（数据库包另见 --pg-offline-dir）
  --bundle PATH          从离线包（目录、.zip 或 .tar.gz）安装/升级；隐含 --offline。升级已安装实例的推荐方式
  --source DIR           指定发布源目录（默认：脚本所在仓库/发布目录）
  --data-dir DIR         数据目录（默认 <安装目录>/data；仅 install 首次设置）
  --install-dir DIR      安装目录（默认 /opt/sulan-ndr；root 权限）
  --port PORT            HTTPS 端口（默认 9443；HTTP 8000 仅供本机开发，不对外监听）
  --admin-password PWD   指定初始管理员 admin 的密码（默认随机生成；仅允许字母数字与 @%+_.-，8~64 位）
  --yes, -y              对确认提示自动回答“是”（用于 --purge / restore / 非交互安装）
  --purge                仅 uninstall：彻底删除数据、证书、备份、安装目录与 ndr 用户（不删系统软件包）
  --force                允许在非 openEuler 24.03 系统上继续（其他系统未验证）
  --skip-deps            跳过系统依赖安装（dnf/yum/apt；假设 python3/pip/openssl/tar/curl 已安装；不影响 PostgreSQL 自动安装）
  --skip-postgres-install 跳过本机 PostgreSQL16/TimescaleDB 自动安装与预加载；使用外部/已预装数据库时必须已可用
  --pg-offline-dir DIR   离线数据库包目录（完整依赖的 RPM 或 DEB）；本轮离线缺数据库时仅从此本地安装，不联网
  --build-frontend       缺少 frontend/dist 时尝试用本机 Node/npm 构建前端
  --latest               仅 restore：使用 backups/ 中最新的备份
  --include-pcap         仅 backup：把 data/pcap 一并打包（默认备份不含 PCAP；升级前备份始终排除）
  -h, --help             显示本帮助

架构与离线说明：
  * 自动按 uname -m 选择架构（x86_64 或 aarch64），并使用对应目录 deploy/wheelhouse/<arch>
    （CPython 3.11、Linux manylinux2014/glibc>=2.17 的 wheel）。Windows/macOS wheel 不能用于 Linux。
  * 离线安装要求目标机 python3 为 3.11（openEuler 24.03 LTS 自带 Python 3.11.6）；在线安装要求 >= 3.11。
  * 离线包由 scripts/build-release.sh 生成 .zip（可分别产出 x86_64 / aarch64 包与合并 all 包，命名带版本号）；
    离线 wheelhouse 重建脚本：scripts/build-wheelhouse.sh。
  * 解压 .zip 需要 python3 的 zipfile 模块（openEuler 24.03 自带 Python 3.11）或 unzip 命令；
    安装器 --bundle 直接支持 .zip，未安装 unzip 时自动使用 python3 zipfile 安全解压，也兼容 .tar.gz。

示例：
  # 原生模式在线安装（openEuler 24.03）：自动安装 PostgreSQL 16 + TimescaleDB（官方 EL9 源）并初始化
  sudo bash install.sh install --yes
  # 使用外部或手工预装的 PostgreSQL；不再自动安装本机软件（--skip-postgres-install）
  sudo bash install.sh install --skip-postgres-install --yes
  # 完全离线：使用内嵌 wheelhouse 与本地 PostgreSQL16/TimescaleDB RPM/DEB 完整依赖目录
  sudo bash install.sh install --offline --bundle sulan-ndr-1.0.0-offline-all.zip --pg-offline-dir /opt/pg16-packages --yes
  # openEuler 官方 EL9 包依赖不满足时：可换 --mode docker（内置 timescaledb 镜像）或离线包；不会静默跳过
  sudo bash install.sh install --mode docker --yes
  # 原生模式离线安装（已预装完整 PostgreSQL16+TimescaleDB，或加 --pg-offline-dir 提供完整本地包；按本机架构选择 wheelhouse）
  sudo bash install.sh install --offline --bundle sulan-ndr-1.0.0-offline-all.zip --pg-offline-dir /opt/pg16-packages --yes
  # 离线升级
  sudo bash install.sh upgrade --bundle sulan-ndr-1.0.1-offline-all.zip --yes
  # Docker 模式
  sudo bash install.sh install --mode docker --yes
  # 日常运维（安装后 /usr/local/bin/ndrctl 可用）
  ndrctl status && ndrctl doctor
  ndrctl backup
  ndrctl restore --latest --yes
  ndrctl uninstall            # 保留 data 与证书
  ndrctl uninstall --purge --yes

安装后的目录布局（默认 /opt/sulan-ndr）：
  releases/<版本>-<时间戳>/   版本化发布目录（backend/、frontend/dist、.venv、deploy/wheelhouse/...）
  current -> releases/...     当前运行版本（回滚只需切回旧发布目录）
  data/                       持久数据（ndr.db、.secret、pcap、logs、...）
  deploy/certs/               TLS 证书 server.crt / server.key（自签或复用，不随升级删除）
  backups/                    backup 与 pre_upgrade_ / pre_restore_ 备份
  ndr.env                     运行环境（权限 600，含初始管理员密码等）
  install.json                安装清单（版本/构建/架构/模式/路径/时间）

退出码：
  0 成功；1 一般失败；2 用法/参数/环境校验失败；3 未安装；4 服务启动或健康检查失败；
  5 升级/恢复回滚后仍不健康（需人工介入）。
EOF
}

# ---- 参数默认值 ----
COMMAND=""
MODE=""
MODE_SET=0
OFFLINE=0
BUNDLE=""
SOURCE_DIR=""
DATA_DIR_ARG=""
INSTALL_DIR_ARG=""
PORT_ARG=""
ASSUME_YES=0
PURGE=0
FORCE=0
SKIP_DEPS=0
PG_INSTALL_SKIP=0
PG_OFFLINE_DIR=""
BUILD_FRONTEND=0
ADMIN_PASSWORD_ARG=""
SYSROOT_ARG=""
RESTORE_ARCHIVE=""
RESTORE_LATEST=0
INCLUDE_PCAP=0
SYSROOT=""
PYTHON_BIN=""
ARCH=""
HTTPS_PORT=""
DATA_DIR=""
CERTS_DIR=""
ENV_FILE=""
STATE_FILE=""
RELEASES_DIR=""
BACKUPS_DIR=""
CURRENT_LINK=""
REL_NAME=""
REL_DIR=""
REL_VERSION=""
REL_BUILD=""
REL_BUILD_TIME=""
REL_GIT_COMMIT=""
REL_EDITION="standard"
SRC_DIR=""
OLD_VERSION=""
OLD_BUILD=""
OLD_RELEASE_DIR=""
INSTALLED_AT=""
ADMIN_PASSWORD_PLAIN=""
NDR_USER="$NDR_USER_DEFAULT"
STAGING_DIR=""
NDRCTL_PATH=""
UNIT_DIR=""
UNIT_PATH=""
UPGRADE_DIR=""
OFFLINE_HELPER_PATH=""
OFFLINE_PATH_UNIT="sulan-ndr-offline-upgrade.path"
OFFLINE_SERVICE_UNIT="sulan-ndr-offline-upgrade.service"
OFFLINE_PATH_UNIT_PATH=""
OFFLINE_SERVICE_UNIT_PATH=""
DOCKER_COMPOSE_CMD=""
STATE_VERSION=""
STATE_BUILD=""
STATE_ARCH=""
STATE_INSTALLED=""

_need_val() {
  if [ "$#" -lt 2 ] || [ -z "${2:-}" ]; then
    die "选项 ${1} 需要一个参数" 2
  fi
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    install|upgrade|uninstall|status|restart|backup|restore|doctor)
      if [ -z "$COMMAND" ]; then COMMAND="$1"; else die "多余的子命令: $1" 2; fi
      ;;
    -h|--help) COMMAND="help" ;;
    --mode) _need_val "$@"; MODE="$2"; MODE_SET=1; shift ;;
    --mode=*) MODE="${1#*=}"; MODE_SET=1 ;;
    --docker) MODE="docker"; MODE_SET=1 ;;
    --native) MODE="native"; MODE_SET=1 ;;
    --offline) OFFLINE=1 ;;
    --bundle) _need_val "$@"; BUNDLE="$2"; OFFLINE=1; shift ;;
    --bundle=*) BUNDLE="${1#*=}"; OFFLINE=1 ;;
    --source) _need_val "$@"; SOURCE_DIR="$2"; shift ;;
    --source=*) SOURCE_DIR="${1#*=}" ;;
    --data-dir) _need_val "$@"; DATA_DIR_ARG="$2"; shift ;;
    --data-dir=*) DATA_DIR_ARG="${1#*=}" ;;
    --install-dir) _need_val "$@"; INSTALL_DIR_ARG="$2"; shift ;;
    --install-dir=*) INSTALL_DIR_ARG="${1#*=}" ;;
    --port) _need_val "$@"; PORT_ARG="$2"; shift ;;
    --port=*) PORT_ARG="${1#*=}" ;;
    --admin-password) _need_val "$@"; ADMIN_PASSWORD_ARG="$2"; shift ;;
    --admin-password=*) ADMIN_PASSWORD_ARG="${1#*=}" ;;
    --sysroot) _need_val "$@"; SYSROOT_ARG="$2"; shift ;;
    --sysroot=*) SYSROOT_ARG="${1#*=}" ;;
    --yes|-y) ASSUME_YES=1 ;;
    --purge) PURGE=1 ;;
    --force) FORCE=1 ;;
    --skip-deps) SKIP_DEPS=1 ;;
    --skip-postgres-install) PG_INSTALL_SKIP=1 ;;
    --pg-offline-dir) _need_val "$@"; PG_OFFLINE_DIR="$2"; shift ;;
    --pg-offline-dir=*) PG_OFFLINE_DIR="${1#*=}" ;;
    --build-frontend) BUILD_FRONTEND=1 ;;
    --latest) RESTORE_LATEST=1 ;;
    --include-pcap) INCLUDE_PCAP=1 ;;
    -*) die "未知选项: $1（使用 --help 查看用法）" 2 ;;
    *)
      if [ -z "$COMMAND" ]; then COMMAND="$1"
      elif [ -z "$RESTORE_ARCHIVE" ]; then RESTORE_ARCHIVE="$1"
      else die "多余的位置参数: $1" 2
      fi
      ;;
  esac
  shift
done

if [ "$COMMAND" = "help" ]; then
  usage
  exit 0
fi
if [ -z "$COMMAND" ]; then
  usage >&2
  exit 2
fi

if [ -n "$SYSROOT_ARG" ]; then
  case "$SYSROOT_ARG" in /*|[A-Za-z]:/*) ;; *) echo "[ERROR] --sysroot 必须为绝对路径" >&2; exit 2 ;; esac
  SYSROOT="${SYSROOT_ARG%/}"
  if [ ! -d "$SYSROOT" ]; then echo "[ERROR] --sysroot 目录不存在: $SYSROOT" >&2; exit 2; fi
  export SYSROOT
fi

# ---- 安装目录与日志 ----
if [ -n "$INSTALL_DIR_ARG" ]; then
  INSTALL_HOME="$INSTALL_DIR_ARG"
elif [ -f "$SCRIPT_DIR/install.json" ] && [ "$SCRIPT_DIR" != "/" ]; then
  INSTALL_HOME="$SCRIPT_DIR"
elif [ -n "$SYSROOT" ]; then
  INSTALL_HOME="$SYSROOT$NDR_DEFAULT_INSTALL_DIR"
else
  INSTALL_HOME="$NDR_DEFAULT_INSTALL_DIR"
fi
case "$INSTALL_HOME" in /*|[A-Za-z]:/*) ;; *) die "--install-dir 必须为绝对路径: $INSTALL_HOME" 2 ;; esac
INSTALL_HOME="${INSTALL_HOME%/}"
[ -n "$INSTALL_HOME" ] || die "安装目录不能为空" 2

LOG_DIR="${SYSROOT}/var/log/sulan-ndr"
NDR_LOG_FILE=""
if mkdir -p "$LOG_DIR" 2>/dev/null; then
  NDR_LOG_FILE="$LOG_DIR/${COMMAND}-$(date -u +%Y%m%d-%H%M%S)-$$.log"
  : > "$NDR_LOG_FILE" 2>/dev/null || NDR_LOG_FILE=""
fi

STATE_FILE="$INSTALL_HOME/install.json"
ENV_FILE="$INSTALL_HOME/ndr.env"
CERTS_DIR="$INSTALL_HOME/deploy/certs"
BACKUPS_DIR="$INSTALL_HOME/backups"
RELEASES_DIR="$INSTALL_HOME/releases"
CURRENT_LINK="$INSTALL_HOME/current"
UNIT_DIR="${SYSROOT}/etc/systemd/system"
UNIT_PATH="$UNIT_DIR/$NDR_UNIT"
OFFLINE_PATH_UNIT_PATH="$UNIT_DIR/$OFFLINE_PATH_UNIT"
OFFLINE_SERVICE_UNIT_PATH="$UNIT_DIR/$OFFLINE_SERVICE_UNIT"
UPGRADE_DIR="$INSTALL_HOME/upgrade"
OFFLINE_HELPER_PATH="$INSTALL_HOME/deploy/offline_upgrade_helper.py"
NDRCTL_PATH="${SYSROOT}/usr/local/bin/ndrctl"

ARCH="$(ndr_arch)"
case "$ARCH" in
  unsupported:*) die "不支持的 CPU 架构: ${ARCH#unsupported:}（仅支持 x86_64 与 aarch64）" 2 ;;
esac

cleanup_staging() {
  if [ -n "${STAGING_DIR:-}" ] && [ -d "$STAGING_DIR" ]; then
    rm -rf "$STAGING_DIR" || true
  fi
}
trap cleanup_staging EXIT

# =====================================================================
# 通用步骤
# =====================================================================
check_root() {
  if [ -z "$SYSROOT" ] && [ "$(id -u)" -ne 0 ]; then
    die "请使用 root 运行（例如 sudo bash install.sh $COMMAND ...）" 1
  fi
}

check_os() {
  if ndr_os_is_openeuler; then
    log_ok "操作系统: $(ndr_os_field PRETTY_NAME)（openEuler 24.03 LTS，架构 $ARCH）"
    return 0
  fi
  local detected
  detected="$(ndr_os_field PRETTY_NAME || true)"
  local detected_id
  detected_id="$(ndr_os_field ID | tr '[:upper:]' '[:lower:]' || true)"
  case "$detected_id" in
    debian|ubuntu|rhel|centos|rocky|almalinux|ol)
      log_warn "检测到 $detected_id：已启用 PostgreSQL16/TimescaleDB 自动安装与部署脚本路径；整套系统仅对 openEuler 24.03 做基线验证，其他发行版须实机验收"
      return 0 ;;
  esac
  if [ "$FORCE" = 1 ] || [ -n "$SYSROOT" ]; then
    log_warn "当前系统为 ${detected:-未知}，不是受支持的 openEuler 24.03 LTS；继续执行（--force/测试模式），其他系统未验证"
  else
    die "当前系统为 ${detected:-未知}，不是 openEuler 24.03 LTS（目标系统）。若仍要安装请加 --force（其他系统未验证）" 2
  fi
}

detect_python_for_install() {
  PYTHON_BIN="$(command -v python3 2>/dev/null || true)"
  if [ -z "$PYTHON_BIN" ] && command -v python3.11 >/dev/null 2>&1; then
    PYTHON_BIN="$(command -v python3.11)"
  fi
}

check_python_version() {
  local pyver major minor
  [ -n "$PYTHON_BIN" ] || die "需要 python3（openEuler: dnf install -y python3 python3-pip）；未找到 python3" 1
  pyver="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null || true)"
  [ -n "$pyver" ] || die "无法执行 $PYTHON_BIN，请确认 python3 可用于当前用户" 1
  major="${pyver%%.*}"
  minor="${pyver#*.}"
  case "$major$minor" in *[!0-9]*) die "无法识别 Python 版本: $pyver" 2 ;; esac
  if [ "$OFFLINE" = "1" ]; then
    if [ "$major" -ne 3 ] || [ "$minor" -ne 11 ]; then
      die "离线安装要求目标机 python3 为 3.11（wheelhouse 目标为 CPython 3.11 / manylinux）。当前为 $pyver；openEuler 24.03 LTS 自带 Python 3.11.6，请使用该解释器或改用在线模式" 2
    fi
  else
    if [ "$major" -lt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -lt 11 ]; }; then
      die "在线安装要求 Python >= 3.11，当前 python3 为 $pyver" 2
    fi
  fi
  log_info "Python 解释器: $PYTHON_BIN（$pyver）"
}

system_deps_ready() {
  # 升级快速路径：仅当编译/运行所需命令与 Python 头文件都已存在时跳过包管理器。
  # 缺任一项仍走原有 dnf/yum 安装，避免离线或残缺环境被误判为就绪。
  local c inc d found=0
  for c in python3 gcc openssl tar curl; do
    command -v "$c" >/dev/null 2>&1 || return 1
  done
  python3 -m pip --version >/dev/null 2>&1 || return 1
  if ls /usr/include/python3*/Python.h /usr/local/include/python3*/Python.h >/dev/null 2>&1; then
    return 0
  fi
  if command -v python3-config >/dev/null 2>&1; then
    inc="$(python3-config --includes 2>/dev/null || true)"
    [ -n "$inc" ] || return 1
    for d in $inc; do
      case "$d" in
        -I*) [ -f "${d#-I}/Python.h" ] && found=1 ;;
      esac
    done
  fi
  [ "$found" = 1 ] || return 1
  return 0
}

install_dependencies() {
  local mode="${1:-fresh}"
  if [ "$SKIP_DEPS" = 1 ]; then
    log_warn "已跳过系统依赖安装（--skip-deps）"
  elif [ "$mode" = "upgrade" ] && system_deps_ready; then
    log_info "系统依赖已就绪（python3/pip/gcc/openssl/tar/curl/Python 头文件），升级跳过 dnf/yum"
  else
    local pkgs=(python3 python3-pip python3-devel gcc openssl tar curl)
    if command -v dnf >/dev/null 2>&1; then
      log_info "安装系统依赖（dnf）: ${pkgs[*]}"
      if ! run_step "dnf install" dnf install -y --setopt=install_weak_deps=False "${pkgs[@]}"; then
        die "dnf 安装系统依赖失败：请检查软件源/网络；离线环境可先准备 RPM 源或预装依赖后使用 --skip-deps" 1
      fi
    elif command -v yum >/dev/null 2>&1; then
      log_info "安装系统依赖（yum）: ${pkgs[*]}"
      if ! run_step "yum install" yum install -y "${pkgs[@]}"; then
        die "yum 安装系统依赖失败：请检查软件源/网络，或预装依赖后使用 --skip-deps" 1
      fi
    elif command -v apt-get >/dev/null 2>&1 && grep -Eq '^ID="?(debian|ubuntu)"?$' /etc/os-release; then
      local apt_pkgs=(python3 python3-pip python3-venv python3-dev gcc libssl-dev openssl tar curl ca-certificates)
      log_info "安装系统依赖（apt-get，Debian/Ubuntu）: ${apt_pkgs[*]}"
      if ! run_step "apt-get update" env DEBIAN_FRONTEND=noninteractive apt-get update; then
        die "apt-get update 失败：请检查软件源/网络；离线环境可先准备 DEB 后使用 --skip-deps" 1
      fi
      if ! run_step "apt-get install" env DEBIAN_FRONTEND=noninteractive apt-get install -y "${apt_pkgs[@]}"; then
        die "apt-get 安装系统依赖失败：请检查软件源/网络；离线环境可先准备 DEB 后使用 --skip-deps" 1
      fi
    else
      log_warn "未找到 dnf/yum，假定系统依赖（python3/python3-pip/gcc/openssl/tar/curl）已预装"
    fi
  fi
  local c
  for c in python3 tar; do
    command -v "$c" >/dev/null 2>&1 || die "缺少必需命令: $c（请安装后重试，或去掉 --skip-deps）" 1
  done
  command -v curl >/dev/null 2>&1 || log_warn "未找到 curl：健康检查将失败，请安装 curl"
  command -v openssl >/dev/null 2>&1 || log_warn "未找到 openssl：仅在已有 TLS 证书时才能继续"
}

ensure_user() {
  local user="$1"
  if id -u "$user" >/dev/null 2>&1; then
    log_info "系统用户已存在: $user"
    return 0
  fi
  log_info "创建专用系统用户: $user"
  if ! run_logged useradd --system --user-group --home-dir "$INSTALL_HOME" --no-create-home --shell /sbin/nologin "$user"; then
    if ! run_logged useradd --system --home-dir "$INSTALL_HOME" --no-create-home --shell /sbin/nologin "$user"; then
      die "创建系统用户 $user 失败（需要 root 且系统提供 useradd）" 1
    fi
  fi
}

ensure_secret() {
  local secret="$DATA_DIR/.secret"
  mkdir -p "$DATA_DIR"
  if [ -s "$secret" ]; then
    log_info "复用已有数据目录密钥: $secret"
    chmod 600 "$secret" 2>/dev/null || true
    return 0
  fi
  log_info "生成数据目录密钥: $secret"
  if command -v python3 >/dev/null 2>&1; then
    ( umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(48))' > "$secret" )
  else
    ( umask 077; od -An -tx1 -N48 /dev/urandom | tr -d ' \n' > "$secret" )
  fi
  [ -s "$secret" ] || die "生成数据目录密钥失败: $secret" 1
  chmod 600 "$secret" 2>/dev/null || true
}

ensure_certs() {
  local crt="$CERTS_DIR/server.crt" key="$CERTS_DIR/server.key"
  mkdir -p "$CERTS_DIR"
  if [ -s "$crt" ] && [ -s "$key" ]; then
    log_info "复用已有 TLS 证书: $crt"
    return 0
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    die "缺少 openssl，无法生成自签 TLS 证书；请安装 openssl 或手工把证书放到 $CERTS_DIR/server.crt 与 server.key" 1
  fi
  log_info "生成自签 TLS 证书（CN=sulan-ndr，RSA 2048，825 天）: $CERTS_DIR"
  local host_ip host_name san rc=0
  host_ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  host_name="$(hostname 2>/dev/null || echo sulan-ndr)"
  san="DNS:localhost,DNS:$host_name,IP:127.0.0.1"
  case "$host_ip" in
    ''|*[!0-9.]*) ;;
    *) san="$san,IP:$host_ip" ;;
  esac
  run_logged openssl req -x509 -nodes -newkey rsa:2048 -days 825 -sha256 -keyout "$key" -out "$crt" -subj "/CN=sulan-ndr" -addext "subjectAltName=$san" || rc=$?
  if [ "$rc" -ne 0 ] || [ ! -s "$crt" ] || [ ! -s "$key" ]; then
    log_warn "openssl 带 -addext 生成失败，回退为不带 SAN 的自签证书"
    run_step "生成自签 TLS 证书" openssl req -x509 -nodes -newkey rsa:2048 -days 825 -sha256 -keyout "$key" -out "$crt" -subj "/CN=sulan-ndr" || die "生成自签 TLS 证书失败" 1
  fi
  [ -s "$crt" ] && [ -s "$key" ] || die "生成自签 TLS 证书失败（文件为空）: $CERTS_DIR" 1
  chmod 600 "$key" 2>/dev/null || true
  chmod 644 "$crt" 2>/dev/null || true
  log_ok "TLS 证书已就绪: $crt"
}

confirm_or_die() {
  local prompt="$1"
  if [ "$ASSUME_YES" = 1 ]; then
    return 0
  fi
  if [ ! -t 0 ]; then
    die "确认失败：$prompt —— 非交互环境请显式传入 --yes" 2
  fi
  local ans=""
  printf '%s [y/N] ' "$prompt" > /dev/tty
  IFS= read -r ans < /dev/tty || ans=""
  case "$ans" in
    y|Y|yes|YES) return 0 ;;
    *) die "已取消" 1 ;;
  esac
}

# ---- 发布源解析 ----
extract_bundle_zip() {
  local zsrc="$1" dest="$2"
  if command -v python3 >/dev/null 2>&1 && python3 -c 'import zipfile' >/dev/null 2>&1; then
    python3 - "$zsrc" "$dest" <<'PY'
import os
import stat
import sys
import zipfile

zpath, dest = sys.argv[1], sys.argv[2]
root = os.path.realpath(dest)
with zipfile.ZipFile(zpath) as zf:
    infos = zf.infolist()
    for zi in infos:
        name = zi.filename.replace('\\', '/')
        if not name or name.startswith('/') or (len(name) >= 2 and name[1] == ':'):
            raise SystemExit('unsafe zip path: ' + zi.filename)
        if any(part == '..' for part in name.split('/')):
            raise SystemExit('unsafe zip path: ' + zi.filename)
        mode = zi.external_attr >> 16
        if stat.S_ISLNK(mode):
            raise SystemExit('symlink not allowed in zip: ' + zi.filename)
        target = os.path.realpath(os.path.join(dest, name))
        if not (target == root or target.startswith(root + os.sep)):
            raise SystemExit('unsafe zip path: ' + zi.filename)
    for zi in infos:
        name = zi.filename.replace('\\', '/')
        target = os.path.join(dest, name)
        mode = (zi.external_attr >> 16) & 0o777
        if zi.is_dir() or name.endswith('/'):
            os.makedirs(target, exist_ok=True)
            if mode:
                try:
                    os.chmod(target, mode | 0o700)
                except OSError:
                    pass
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with zf.open(zi) as src, open(target, 'wb') as out:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                out.write(chunk)
        if mode:
            try:
                os.chmod(target, mode)
            except OSError:
                pass
PY
    return $?
  fi
  if command -v unzip >/dev/null 2>&1; then
    if unzip -Z1 "$zsrc" 2>/dev/null | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
      return 2
    fi
    unzip -q "$zsrc" -d "$dest"
    return $?
  fi
  return 127
}

resolve_source() {
  local bundle=""
  if [ -n "$BUNDLE" ]; then
    bundle="$BUNDLE"
    if [ -d "$bundle" ]; then
      SRC_DIR="$(cd "$bundle" && pwd)"
      return 0
    fi
    [ -f "$bundle" ] || die "找不到离线包: $bundle" 2
    mkdir -p "$INSTALL_HOME"
    STAGING_DIR="$INSTALL_HOME/.staging/src-$$"
    rm -rf "$STAGING_DIR"
    mkdir -p "$STAGING_DIR"
    local bundle_src
    bundle_src="$(posix_path "$bundle")"
    case "$bundle_src" in
      *.zip|*.ZIP)
        run_step "校验并解压离线 ZIP 包: $bundle" extract_bundle_zip "$bundle_src" "$STAGING_DIR" || die "解压离线 ZIP 包失败（需要 python3 zipfile 或 unzip；离线包须为有效 ZIP）: $bundle" 2
        ;;
      *)
        tar -tzf "$bundle_src" >/dev/null 2>&1 || die "无法读取离线包（支持目录、.zip 或 .tar.gz）: $bundle" 2
        if tar -tzf "$bundle_src" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
          die "离线包包含不安全路径（绝对路径或 ..）: $bundle" 2
        fi
        run_step "解包离线包: $bundle" tar -xzf "$bundle_src" -C "$STAGING_DIR" || die "解包离线包失败: $bundle" 2
        ;;
    esac
    if [ -d "$STAGING_DIR/backend/app" ] && [ -f "$STAGING_DIR/VERSION" ]; then
      SRC_DIR="$STAGING_DIR"
    else
      local d cand=""
      for d in "$STAGING_DIR"/*/; do
        if [ -d "$d/backend/app" ] && [ -f "$d/VERSION" ]; then cand="${d%/}"; break; fi
      done
      [ -n "$cand" ] || die "离线包结构不正确（缺少 backend/app 或 VERSION）: $bundle" 2
      SRC_DIR="$cand"
    fi
  elif [ -n "$SOURCE_DIR" ]; then
    [ -d "$SOURCE_DIR" ] || die "--source 目录不存在: $SOURCE_DIR" 2
    SRC_DIR="$(cd "$SOURCE_DIR" && pwd)"
  else
    SRC_DIR="$SCRIPT_DIR"
  fi
  return 0
}

validate_source() {
  local src="$1"
  [ -d "$src" ] || die "发布源目录不存在: $src" 2
  [ -f "$src/backend/app/main.py" ] || die "发布源缺少 backend/app/main.py: $src" 2
  [ -f "$src/backend/requirements.txt" ] || die "发布源缺少 backend/requirements.txt: $src" 2
  [ -f "$src/VERSION" ] || die "发布源缺少 VERSION: $src" 2
  [ -f "$src/install.sh" ] || die "发布源缺少 install.sh: $src" 2
  [ -f "$src/deploy/lib/common.sh" ] || die "发布源缺少 deploy/lib/common.sh: $src" 2
  # T66：在线安装需要纯标准库进度包装器；离线分支不依赖它（保持离线分支不变）
  if [ "$MODE" = "native" ] && [ "$OFFLINE" != "1" ]; then
    [ -f "$src/deploy/lib/pip_progress.py" ] || die "在线安装需要 deploy/lib/pip_progress.py（发布源不完整）: $src" 2
  fi
  [ -f "$src/deploy/systemd/sulan-ndr.service.in" ] || die "发布源缺少 deploy/systemd/sulan-ndr.service.in: $src" 2
  if [ ! -f "$src/frontend/dist/index.html" ]; then
    if [ "$BUILD_FRONTEND" = 1 ] && command -v npm >/dev/null 2>&1 && [ -f "$src/frontend/package.json" ]; then
      log_info "frontend/dist 缺失，使用 Node/npm 构建前端（--build-frontend）"
      if ! ( cd "$src/frontend" && run_step "前端构建（npm run build）" npm run build ); then
        die "前端构建失败：请先在带 Node 的环境执行 npm ci && npm run build，或使用包含 frontend/dist 的离线包" 2
      fi
    else
      die "发布源缺少预构建前端 frontend/dist/index.html（请在带 Node 的环境构建，或使用包含 frontend/dist 的离线包；有 Node 时可加 --build-frontend）" 2
    fi
  fi
  return 0
}

resolve_build_info() {
  local src="$1" rv rb rt rc re commit
  [ -f "$src/VERSION" ] || die "发布源缺少 VERSION: $src" 2
  REL_VERSION="$(tr -d ' \r\n' < "$src/VERSION")"
  printf '%s' "$REL_VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+([.+-][A-Za-z0-9._+-]+)?$' || die "VERSION 格式非法: $REL_VERSION" 2
  if [ -f "$src/RELEASE.json" ]; then
    rv="$(ndr_json_get "$src/RELEASE.json" version '')"
    if [ -n "$rv" ]; then
      rb="$(ndr_json_get "$src/RELEASE.json" build '')"
      rt="$(ndr_json_get "$src/RELEASE.json" build_time '')"
      rc="$(ndr_json_get "$src/RELEASE.json" git_commit '')"
      re="$(ndr_json_get "$src/RELEASE.json" edition '')"
      [ "$rv" = "$REL_VERSION" ] || die "RELEASE.json 版本（$rv）与 VERSION（$REL_VERSION）不一致" 2
      REL_BUILD="${rb:-$REL_VERSION}"
      REL_BUILD_TIME="${rt:-$(ndr_now_utc)}"
      REL_GIT_COMMIT="${rc:-nogit}"
      REL_EDITION="${re:-standard}"
      log_info "构建信息来自 RELEASE.json: version=$REL_VERSION build=$REL_BUILD git=$REL_GIT_COMMIT"
      return 0
    fi
  fi
  commit="${NDR_GIT_COMMIT:-$(git -C "$src" rev-parse --short=7 HEAD 2>/dev/null || true)}"
  [ -n "$commit" ] || commit="nogit"
  REL_BUILD="${NDR_BUILD:-${REL_VERSION}.$(date -u +%Y%m%d%H%M%S).${commit}}"
  REL_BUILD_TIME="$(ndr_now_utc)"
  REL_GIT_COMMIT="$commit"
  REL_EDITION="${NDR_EDITION:-standard}"
  log_info "构建信息（安装时生成）: version=$REL_VERSION build=$REL_BUILD git=$REL_GIT_COMMIT"
  return 0
}

# ---- 发布目录准备 ----
copy_release_payload() {
  local src="$1" rel="$2" f
  mkdir -p "$rel/backend" "$rel/frontend" "$rel/deploy"
  cp -R "$src/backend/app" "$rel/backend/app"
  cp "$src/backend/requirements.txt" "$rel/backend/requirements.txt"
  # T43: 发布目录同时保留依赖锁文件，便于离线审计与 WebSocket 支持验证（非运行时必需）
  if [ -f "$src/backend/requirements.lock" ]; then cp "$src/backend/requirements.lock" "$rel/backend/requirements.lock"; fi
  find "$rel/backend/app" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$rel/backend/app" -type f -name '*.pyc' -delete 2>/dev/null || true
  cp -R "$src/frontend/dist" "$rel/frontend/dist"
  cp "$src/VERSION" "$rel/VERSION"
  cp "$src/install.sh" "$rel/install.sh"
  # T64: MPL-2.0 许可证随发布载荷复制到安装后的发布目录，RELEASE.json 同步声明 license
  if [ -f "$src/LICENSE" ]; then
    cp "$src/LICENSE" "$rel/LICENSE"
  else
    log_error "发布源缺少 LICENSE（MPL-2.0）：$src/LICENSE"
    return 1
  fi
  for f in Dockerfile Dockerfile.dockerignore docker-compose.yml docker-compose.host.yml docker-entrypoint.sh healthcheck.py migrate.py backup.py restore_postgres.py postgres_setup.py postgres_install.py migrate_sqlite_to_pg.py; do
    if [ -f "$src/deploy/$f" ]; then cp "$src/deploy/$f" "$rel/deploy/$f"; fi
  done
  cp -R "$src/deploy/lib" "$rel/deploy/lib"
  # T66：在线 pip 进度包装器（纯标准库 Python 3.11）；确保可读可执行（实际以 python3 -B 调用）
  if [ -f "$rel/deploy/lib/pip_progress.py" ]; then chmod 755 "$rel/deploy/lib/pip_progress.py" 2>/dev/null || true; fi
  cp -R "$src/deploy/systemd" "$rel/deploy/systemd"
  # T75：系统内离线整机升级 root 助手（旧发布包缺失时保持兼容，不阻断安装）
  if [ -f "$src/deploy/offline_upgrade_helper.py" ]; then
    cp "$src/deploy/offline_upgrade_helper.py" "$rel/deploy/offline_upgrade_helper.py"
    chmod 755 "$rel/deploy/offline_upgrade_helper.py" 2>/dev/null || true
  fi
  if [ -d "$src/deploy/wheelhouse/$ARCH" ]; then
    mkdir -p "$rel/deploy/wheelhouse"
    cp -R "$src/deploy/wheelhouse/$ARCH" "$rel/deploy/wheelhouse/$ARCH"
    for f in README.md verify_wheelhouse.py; do
      if [ -f "$src/deploy/wheelhouse/$f" ]; then cp "$src/deploy/wheelhouse/$f" "$rel/deploy/wheelhouse/$f"; fi
    done
  fi
  if [ -d "$src/deploy/images" ]; then cp -R "$src/deploy/images" "$rel/deploy/images"; fi
  if [ -d "$src/scripts" ]; then cp -R "$src/scripts" "$rel/scripts"; fi
  if [ -f "$src/docs/DEPLOYMENT.md" ]; then
    mkdir -p "$rel/docs"
    cp "$src/docs/DEPLOYMENT.md" "$rel/docs/DEPLOYMENT.md"
  fi
  rm -f "$rel/RELEASE.json"
  ndr_write_json "$rel/RELEASE.json" \
    "product=$NDR_PRODUCT" "version=$REL_VERSION" "build=$REL_BUILD" "build_time=$REL_BUILD_TIME" \
    "git_commit=$REL_GIT_COMMIT" "arch=$ARCH" "release=$REL_NAME" "created_at=$(ndr_now_utc)" "license=MPL-2.0" "edition=$REL_EDITION"
  ndr_inject_frontend_version "$rel/frontend/dist" "$REL_VERSION" "$REL_BUILD"
  chmod 755 "$rel/install.sh" 2>/dev/null || true
  if [ -d "$rel/deploy" ]; then chmod 755 "$rel/deploy/docker-entrypoint.sh" "$rel/deploy/healthcheck.py" "$rel/deploy/migrate.py" "$rel/deploy/backup.py" "$rel/deploy/restore_postgres.py" "$rel/deploy/postgres_setup.py" "$rel/deploy/postgres_install.py" "$rel/deploy/migrate_sqlite_to_pg.py" 2>/dev/null || true; fi
  return 0
}

prepare_python_env() {
  local rel="$1" venv="$1/.venv" wh="$1/deploy/wheelhouse/$ARCH" py
  log_info "创建虚拟环境: $venv"
  if ! run_step "python3 -m venv" "$PYTHON_BIN" -m venv "$venv"; then
    log_error "创建虚拟环境失败：请确认已安装 python3-pip/python3-devel/gcc（dnf install -y python3-pip python3-devel gcc）"
    return 1
  fi
  py="$venv/bin/python"
  if [ ! -x "$py" ]; then
    log_error "虚拟环境不完整：缺少 $py"
    return 1
  fi
  if [ "$OFFLINE" = "1" ]; then
    if [ ! -d "$wh" ] || ! ls "$wh"/*.whl >/dev/null 2>&1; then
      log_error "离线安装缺少 Linux wheelhouse：$wh（需要 CPython 3.11 / manylinux_$ARCH 的 wheel）。请使用完整离线包，或在联网环境执行 scripts/build-wheelhouse.sh 生成后再打包。"
      return 1
    fi
    if ls "$wh"/*.whl 2>/dev/null | grep -Eq '(win_amd64|win32|win_arm64|macosx)'; then
      log_error "离线 wheelhouse 含 Windows/macOS wheel（Windows wheel 不能用于 Linux）：$(ls "$wh"/*.whl 2>/dev/null | grep -E '(win_amd64|win32|win_arm64|macosx)' | head -3 | tr '\n' ' ')。请用 scripts/build-wheelhouse.sh 按 manylinux_$ARCH 重新准备"
      return 1
    fi
    if ! ls "$wh"/*.whl 2>/dev/null | grep -Eq "(manylinux[^ ]*_${ARCH}|-none-any)\.whl\$"; then
      log_error "wheelhouse 中没有适用于 Linux $ARCH 的 wheel（需要 manylinux_$ARCH 或 pure none-any 标签）：$wh。请确认离线包架构与目标机一致"
      return 1
    fi
    if [ -f "$wh/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then
      if ! run_step "校验 wheelhouse SHA256SUMS" bash -c 'cd "$1" && sha256sum -c SHA256SUMS --quiet' _ "$wh"; then
        log_error "wheelhouse SHA256SUMS 校验失败：$wh"
        return 1
      fi
    fi
    if ! run_step "离线安装 Python 依赖（pip --no-index --find-links $wh）" "$py" -m pip install --disable-pip-version-check --no-compile --no-index --find-links "$wh" --only-binary=:all: -r "$rel/backend/requirements.txt"; then
      log_error "离线 pip 安装失败：wheelhouse 与目标 Python/架构不匹配或缺包（详见 $NDR_LOG_FILE）"
      return 1
    fi
  else
    # T66：在线安装使用纯标准库进度包装器：终端实时显示 key 行与递增计数，完整 pip stdout/stderr 只写一份日志，
    # 保留 pip 真实退出码；离线分支保持 run_step + wheelhouse 不变。
    local pip_helper="$rel/deploy/lib/pip_progress.py" pip_req="$rel/backend/requirements.txt" pip_lock="$rel/backend/requirements.lock" pip_rc=0
    log_info "在线安装 Python 依赖（pip -r backend/requirements.txt，实时显示进度）"
    if [ ! -f "$pip_helper" ]; then
      log_error "缺少在线依赖安装进度脚本：$pip_helper（发布源 deploy/lib 不完整）"
      return 1
    fi
    "$PYTHON_BIN" -B "$pip_helper" \
      --log "${NDR_LOG_FILE:-}" \
      --requirements "$pip_req" \
      --lock "$pip_lock" \
      --tty auto \
      -- "$py" -m pip install --disable-pip-version-check --no-compile -r "$pip_req" || pip_rc=$?
    if [ "$pip_rc" -ne 0 ]; then
      log_error "在线安装 Python 依赖失败（pip 退出码 ${pip_rc}）"
      log_error "在线 pip 安装失败：请检查网络/软件源；离线环境请改用 --offline 或完整离线包（--bundle）"
      if [ -n "${NDR_LOG_FILE:-}" ] && [ -s "$NDR_LOG_FILE" ]; then
        log_error "日志末尾 20 行（完整日志：$NDR_LOG_FILE）："
        # 仅把日志末尾显示到终端，不再通过 log_error 回写部署日志，确保完整 pip 原始输出在日志中只保留一份
        tail -n 20 "$NDR_LOG_FILE" | while IFS= read -r line; do printf '%s [ERROR]     %s\n' "$(_ndr_ts)" "$line" >&2; done
      fi
      return "$pip_rc"
    fi
    log_ok "在线安装 Python 依赖完成（pip 退出码 0，完整日志：${NDR_LOG_FILE:-未启用}）"
  fi
  # T44: 清除 venv 引导 pip 与依赖安装产生的字节码，确保安装发布目录 0 pyc（运行时由 PYTHONDONTWRITEBYTECODE=1 禁止再生成）
  find "$rel" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$rel" -type f -name '*.pyc' -delete 2>/dev/null || true
  return 0
}

prepare_release() {
  local src="$1" name="$2"
  mkdir -p "$RELEASES_DIR"
  REL_NAME="$name"
  REL_DIR="$RELEASES_DIR/$name"
  rm -rf "$REL_DIR"
  log_info "准备发布目录: $REL_DIR"
  if ! copy_release_payload "$src" "$REL_DIR"; then
    log_error "复制发布文件失败: $src"
    return 1
  fi
  if [ "$MODE" = "native" ]; then
    if ! prepare_python_env "$REL_DIR"; then
      return 1
    fi
  else
    log_info "Docker 模式：跳过虚拟环境/pip（依赖在容器镜像内安装）"
  fi
  # T72：调用方 umask 可能为 0077/0027（如系统内离线升级 systemd 服务），新 release 树必须对运行用户 ndr
  # 可读、可进入；否则 systemd WorkingDirectory=/opt/sulan-ndr/current 会报 CHDIR Permission denied。
  if ! chmod 755 "$RELEASES_DIR" "$REL_DIR" 2>/dev/null; then
    log_error "无法设置发布目录权限: $REL_DIR"
    return 1
  fi
  if ! chmod -R u+rwX,go+rX "$REL_DIR" 2>/dev/null; then
    log_error "无法设置发布目录树权限: $REL_DIR"
    return 1
  fi
  return 0
}

init_env_file() {
  # 用法: init_env_file [fresh|upgrade]
  # 安全规则（T59）：只在“尚未初始化管理员”时生成/写入 NDR_INITIAL_ADMIN_PASSWORD；
  # 已有管理员时绝不改写/回写该键（用户已从 ndr.env 删除则保持不存在），也不重置管理员密码。
  local mode="${1:-fresh}" existing_pw="" has_pw=0 admin_state="" write_pw=0
  if [ -f "$ENV_FILE" ]; then
    if existing_pw="$(ndr_env_get "$ENV_FILE" NDR_INITIAL_ADMIN_PASSWORD 2>/dev/null)" && [ -n "$existing_pw" ]; then
      has_pw=1
    else
      existing_pw=""
    fi
  else
    {
      echo "# 溯澜 NDR 运行环境（由 install.sh 生成；修改后执行 ndrctl restart 生效）"
      echo "# 由 systemd EnvironmentFile 与 docker --env-file 读取：每行 KEY=VALUE，值不要加引号、不要含空格或特殊字符。"
    } > "$ENV_FILE"
  fi
  chmod 600 "$ENV_FILE" 2>/dev/null || true
  if [ -n "$ADMIN_PASSWORD_ARG" ]; then
    printf '%s' "$ADMIN_PASSWORD_ARG" | grep -Eq '^[A-Za-z0-9@%+_.-]{8,64}$' || die "管理员密码格式非法：仅允许字母、数字与 @ % + _ . -，长度 8~64" 2
  fi
  admin_state="$(ndr_admin_password_state "$DATA_DIR/ndr.db" "${PYTHON_BIN:-python3}")"
  case "$admin_state" in
    none)
      # 管理员账号尚未创建：本次 migrate/bootstrap 将创建初始管理员并使用该口令。
      if [ -n "$ADMIN_PASSWORD_ARG" ]; then
        ADMIN_PASSWORD_PLAIN="$ADMIN_PASSWORD_ARG"
      elif [ "$has_pw" = 1 ]; then
        ADMIN_PASSWORD_PLAIN="$existing_pw"
      else
        ADMIN_PASSWORD_PLAIN="$(ndr_random_password)"
        [ -n "$ADMIN_PASSWORD_PLAIN" ] || die "生成初始管理员密码失败" 1
      fi
      write_pw=1
      ;;
    pending|changed)
      # 管理员账号已存在：升级/重装不改写该凭据键，不覆盖用户已删除的状态。
      if [ "$has_pw" = 1 ]; then
        ADMIN_PASSWORD_PLAIN="$existing_pw"
      else
        ADMIN_PASSWORD_PLAIN=""
        if [ "$admin_state" = "pending" ]; then
          log_warn "管理员尚未完成首次改密，但 $ENV_FILE 未设置 NDR_INITIAL_ADMIN_PASSWORD；保留现状，不生成新口令、不重置管理员密码（如初始口令遗失，请按管理员口令重置流程处理）"
        else
          log_info "管理员已完成首次改密或账号已初始化；保留 $ENV_FILE 现状，不重新写入 NDR_INITIAL_ADMIN_PASSWORD"
        fi
      fi
      if [ -n "$ADMIN_PASSWORD_ARG" ]; then
        log_warn "--admin-password 仅在首次初始化管理员时生效；现有管理员账号不会被重置，本次不将其写入 $ENV_FILE"
      fi
      ;;
    *)
      # 无法判断管理员状态：保守处理，绝不生成新口令。
      if [ "$has_pw" = 1 ]; then
        ADMIN_PASSWORD_PLAIN="$existing_pw"
      else
        ADMIN_PASSWORD_PLAIN=""
      fi
      log_warn "无法读取管理员账号状态（$DATA_DIR/ndr.db）；保守处理：不生成新口令，也不改写 NDR_INITIAL_ADMIN_PASSWORD"
      if [ -n "$ADMIN_PASSWORD_ARG" ]; then
        log_warn "--admin-password 仅在首次初始化管理员时生效；无法确认管理员状态时忽略该项"
      fi
      ;;
  esac
  log_info "写入运行环境文件: $ENV_FILE"
  ndr_env_set "$ENV_FILE" NDR_ENV "production"
  ndr_env_set "$ENV_FILE" NDR_DEMO_MODE "false"
  ndr_env_set "$ENV_FILE" NDR_SEED_DEMO "false"
  ndr_env_set "$ENV_FILE" NDR_EDITION "release"
  ndr_env_set "$ENV_FILE" NDR_DATA_DIR "$DATA_DIR"
  ndr_env_set "$ENV_FILE" NDR_TLS_CERT "$CERTS_DIR/server.crt"
  ndr_env_set "$ENV_FILE" NDR_TLS_KEY "$CERTS_DIR/server.key"
  ndr_env_set "$ENV_FILE" NDR_CERTS_DIR "$CERTS_DIR"
  ndr_env_set "$ENV_FILE" NDR_HTTPS_PORT "$HTTPS_PORT"
  ndr_env_set "$ENV_FILE" NDR_HTTP_HOST "127.0.0.1"
  ndr_env_set "$ENV_FILE" NDR_INSTALL_HOME "$INSTALL_HOME"
  ndr_env_set "$ENV_FILE" NDR_LOG_LEVEL "INFO"
  ndr_env_set "$ENV_FILE" NDR_BUILD "$REL_BUILD"
  ndr_env_set "$ENV_FILE" NDR_GIT_COMMIT "$REL_GIT_COMMIT"
  ndr_env_set "$ENV_FILE" NDR_ARCH "$ARCH"
  ndr_env_set "$ENV_FILE" NDR_OFFLINE "$OFFLINE"
  ndr_env_set "$ENV_FILE" NDR_IMAGE "sulan-ndr"
  ndr_env_set "$ENV_FILE" NDR_IMAGE_TAG "${REL_VERSION}-${ARCH}"
  ndr_env_set "$ENV_FILE" NDR_BUILD_CONTEXT "$REL_DIR"
  ndr_env_set "$ENV_FILE" NDR_TSDB_ENABLED "1"
  if [ "$MODE" = "docker" ]; then
    local pg_pw pg_port pg_existing_url
    pg_existing_url="$(ndr_env_get "$ENV_FILE" NDR_DATABASE_URL 2>/dev/null || true)"
    pg_pw="$(ndr_env_get "$ENV_FILE" NDR_DB_PASSWORD 2>/dev/null || true)"
    pg_port="${NDR_DB_PORT:-5432}"
    case "$pg_port" in ""|*[!0-9]*) die "NDR_DB_PORT 必须为数字: $pg_port" 2 ;; esac
    if [ -z "$pg_pw" ]; then pg_pw="$(ndr_random_password)"; ndr_env_set "$ENV_FILE" NDR_DB_PASSWORD "$pg_pw"; fi
    if [ -z "$pg_existing_url" ]; then
      ndr_env_set "$ENV_FILE" NDR_DATABASE_URL "postgresql+psycopg://sulan_ndr:${pg_pw}@127.0.0.1:${pg_port}/sulan_ndr"
    fi
  fi
  if [ "$write_pw" = 1 ]; then
    ndr_env_set "$ENV_FILE" NDR_INITIAL_ADMIN_PASSWORD "$ADMIN_PASSWORD_PLAIN"
  fi
  if [ "$mode" = "upgrade" ] && ! grep -q "^[[:space:]]*NDR_INITIAL_ADMIN_PASSWORD=" "$ENV_FILE" 2>/dev/null; then
    log_info "升级保留 $ENV_FILE 现状：未写入 NDR_INITIAL_ADMIN_PASSWORD（不重新生成/回写已移除的初始口令键）"
  fi
  chmod 600 "$ENV_FILE" 2>/dev/null || true
}

prepare_postgres_packages() {
  # 原生 fresh/upgrade 共用：仅缺软件/预加载/服务时自动准备，外部数据库或新装 Docker 内置库不在此处理。
  local rel="$1" helper
  helper="$rel/deploy/postgres_install.py"
  [ "$MODE" = "native" ] || return 0
  if [ "$PG_INSTALL_SKIP" = 1 ]; then
    log_warn "已跳过本机 PostgreSQL16/TimescaleDB 自动安装（--skip-postgres-install）；后续仍由 postgres_setup.py 校验数据库连接"
    return 0
  fi
  if [ ! -f "$helper" ]; then
    log_error "发布载荷缺少 deploy/postgres_install.py，无法自动准备 PostgreSQL/TimescaleDB（疑似旧发布包）"
    return 1
  fi
  local -a pgargs=(--env-file "$ENV_FILE")
  if [ "$OFFLINE" = 1 ] || [ -n "$PG_OFFLINE_DIR" ]; then
    pgargs+=(--offline)
  fi
  if [ -n "$PG_OFFLINE_DIR" ]; then
    pgargs+=(--pg-offline-dir "$PG_OFFLINE_DIR")
  fi
  run_step "PostgreSQL16/TimescaleDB 自动检测、包安装、预加载与服务准备" "$PYTHON_BIN" -B "$helper" "${pgargs[@]}" || {
    log_error "PostgreSQL/TimescaleDB 自动安装或预加载失败：查看上方包管理器/systemctl/pg_isready 输出；可改用 --pg-offline-dir、--mode docker，或修复已有数据库后 --skip-postgres-install；详见 docs/POSTGRESQL_DEPLOYMENT.md"
    return 1
  }
}

provision_database_native() {
  # 已有 PostgreSQL URL 时 helper 只保留，不重置口令；旧 sqlite:// 仅在本次升级显式传参后由新 PostgreSQL URL 取代。
  local rel="$1" url
  [ "$MODE" = "native" ] || return 0
  url="$(ndr_env_get "$ENV_FILE" NDR_DATABASE_URL 2>/dev/null || true)"
  if [ -z "$url" ] || ! printf '%s' "$url" | grep -q '^postgresql+psycopg://'; then
    local -a setup_args=(--env-file "$ENV_FILE")
    case "$url" in sqlite://*) setup_args+=(--migrate-legacy-url) ;; esac
    run_step "原生 PostgreSQL/TimescaleDB 建库与超级用户启用扩展（本机 peer 管理通道）" python3 "$rel/deploy/postgres_setup.py" "${setup_args[@]}" || return 1
  fi
  ndr_env_set "$ENV_FILE" NDR_TSDB_ENABLED "1"
  chmod 600 "$ENV_FILE" 2>/dev/null || true
  return 0
}

migrate_legacy_sqlite() {
  # 仅升级时：旧 SQLite 仍有文件则搬入已启用的 PostgreSQL；成功后保留旧库为 .pre_pg 只读回滚材料。
  local rel="$1" venv_py
  [ -f "$DATA_DIR/ndr.db" ] || return 0
  venv_py="$rel/.venv/bin/python"; [ -x "$venv_py" ] || venv_py="$PYTHON_BIN"
  run_step "SQLite → PostgreSQL 数据迁移（事务提交前校验，不创建 hypertable/PK/FK）" \
    "$venv_py" -B "$rel/deploy/migrate_sqlite_to_pg.py" --sqlite "$DATA_DIR/ndr.db" --env-file "$ENV_FILE" --require-timescale --quiet --json || return 1
  if [ -f "$DATA_DIR/ndr.db" ]; then mv "$DATA_DIR/ndr.db" "$DATA_DIR/ndr.db.pre_pg_$(date -u +%Y%m%d%H%M%S)"; fi
  for ext in -wal -shm -journal; do [ ! -f "$DATA_DIR/ndr.db$ext" ] || mv "$DATA_DIR/ndr.db$ext" "$DATA_DIR/ndr.db.pre_pg$ext"; done
}

run_db_migrate() {
  local rel="$1" venv_py db_url tsdb
  venv_py="$rel/.venv/bin/python"
  if [ ! -x "$venv_py" ]; then venv_py="$PYTHON_BIN"; fi
  db_url="$(ndr_env_get "$ENV_FILE" NDR_DATABASE_URL 2>/dev/null || true)"
  tsdb="$(ndr_env_get "$ENV_FILE" NDR_TSDB_ENABLED 2>/dev/null || true)"
  if [ -z "$db_url" ] || ! printf '%s' "$db_url" | grep -q '^postgresql+psycopg://'; then
    log_error "数据库初始化要求 NDR_DATABASE_URL 指向 PostgreSQL；拒绝回退 SQLite"
    return 1
  fi
  # URL/口令只经子进程环境传递，不展开为命令参数或写日志。
  run_step "数据库初始化/兼容迁移（$rel/deploy/migrate.py）" bash -c 'set -a; . "$1"; set +a; shift; export NDR_DATA_DIR NDR_ENV=production NDR_DEMO_MODE=false NDR_SEED_DEMO=false NDR_EDITION=release; exec "$@"' _ "$ENV_FILE" "$venv_py" "$rel/deploy/migrate.py"
}

render_unit_to_system() {
  local src="${1:-$SRC_DIR}" tpl out tmp
  tpl="$INSTALL_HOME/deploy/systemd/sulan-ndr.service.in"
  if [ ! -f "$tpl" ] && [ -n "$src" ]; then tpl="$src/deploy/systemd/sulan-ndr.service.in"; fi
  if [ ! -f "$tpl" ]; then tpl="$CURRENT_LINK/deploy/systemd/sulan-ndr.service.in"; fi
  if [ ! -r "$tpl" ]; then
    log_error "找不到 systemd 单元模板: $tpl"
    return 1
  fi
  mkdir -p "$UNIT_DIR"
  out="$UNIT_PATH"
  tmp="$out.tmp.$$"
  sed -e "s|@INSTALL_DIR@|$INSTALL_HOME|g" \
      -e "s|@ENV_FILE@|$ENV_FILE|g" \
      -e "s|@PORT@|$HTTPS_PORT|g" \
      -e "s|@CERTS_DIR@|$CERTS_DIR|g" \
      -e "s|@USER@|$NDR_USER|g" "$tpl" > "$tmp"
  mv "$tmp" "$out"
  chmod 644 "$out" 2>/dev/null || true
  log_info "已写入 systemd 单元: $out"
  return 0
}

# ---- T75：系统内离线升级（root 助手 + systemd path unit + upgrade 队列目录）----
ensure_upgrade_layout() {
  local d
  [ "$MODE" = "native" ] || return 0
  mkdir -p "$UPGRADE_DIR" || return 1
  chmod 750 "$UPGRADE_DIR" 2>/dev/null || true
  for d in jobs queue files status logs; do
    mkdir -p "$UPGRADE_DIR/$d" || return 1
    chmod 750 "$UPGRADE_DIR/$d" 2>/dev/null || true
  done
  if id -u "$NDR_USER" >/dev/null 2>&1; then
    chown "$NDR_USER:$NDR_USER" "$UPGRADE_DIR" "$UPGRADE_DIR/jobs" "$UPGRADE_DIR/queue" "$UPGRADE_DIR/files" "$UPGRADE_DIR/status" "$UPGRADE_DIR/logs" 2>/dev/null || log_warn "无法将离线升级目录属主设为 $NDR_USER（升级接口可能不可用）"
  fi
  return 0
}

render_offline_upgrade_units() {
  local dir="$INSTALL_HOME/deploy/systemd" tpl_p tpl_s out tmp py
  tpl_p="$dir/sulan-ndr-offline-upgrade.path.in"
  tpl_s="$dir/sulan-ndr-offline-upgrade.service.in"
  if [ ! -f "$tpl_p" ] || [ ! -f "$tpl_s" ]; then
    log_warn "缺少离线升级 systemd 单元模板（$dir），跳过单元渲染"
    return 0
  fi
  mkdir -p "$UNIT_DIR"
  py="${PYTHON_BIN:-/usr/bin/python3}"
  out="$OFFLINE_PATH_UNIT_PATH"; tmp="$out.tmp.$$"
  sed -e "s|@INSTALL_DIR@|$INSTALL_HOME|g" "$tpl_p" > "$tmp"
  mv "$tmp" "$out"
  chmod 644 "$out" 2>/dev/null || true
  out="$OFFLINE_SERVICE_UNIT_PATH"; tmp="$out.tmp.$$"
  sed -e "s|@INSTALL_DIR@|$INSTALL_HOME|g" -e "s|@PYTHON@|$py|g" "$tpl_s" > "$tmp"
  mv "$tmp" "$out"
  chmod 644 "$out" 2>/dev/null || true
  log_info "已写入离线升级 systemd 单元: $OFFLINE_PATH_UNIT / $OFFLINE_SERVICE_UNIT"
  return 0
}

install_offline_upgrade_assets() {
  local src="$1" helper_src out
  [ "$MODE" = "native" ] || return 0
  ensure_upgrade_layout || return 1
  helper_src="$src/deploy/offline_upgrade_helper.py"
  if [ ! -f "${OFFLINE_HELPER_PATH:-}" ] && [ ! -f "$helper_src" ]; then
    log_warn "发布源未包含离线升级助手 deploy/offline_upgrade_helper.py（旧发布包兼容）：跳过系统内离线升级能力安装"
    return 0
  fi
  if [ -f "$helper_src" ]; then
    cp "$helper_src" "$OFFLINE_HELPER_PATH"
    chmod 755 "$OFFLINE_HELPER_PATH" 2>/dev/null || true
    # 助手由 root 运行，必须 root 所有且不可被 ndr 修改（测试/受限环境 chown 可能失败）
    chown root:root "$OFFLINE_HELPER_PATH" 2>/dev/null || log_warn "无法将 $OFFLINE_HELPER_PATH 属主设为 root:root（受限测试环境可忽略；生产环境必须 root 所有）"
  fi
  if [ ! -f "$INSTALL_HOME/deploy/systemd/sulan-ndr-offline-upgrade.path.in" ] || [ ! -f "$INSTALL_HOME/deploy/systemd/sulan-ndr-offline-upgrade.service.in" ]; then
    log_warn "发布源缺少离线升级 systemd 单元模板：跳过队列监听安装（离线升级接口不可用）"
    return 0
  fi
  render_offline_upgrade_units || return 1
  run_logged systemctl daemon-reload || log_warn "systemctl daemon-reload 返回非零"
  if ! run_step "启用系统内离线升级队列监听（$OFFLINE_PATH_UNIT）" systemctl enable --now "$OFFLINE_PATH_UNIT"; then
    log_warn "启用 $OFFLINE_PATH_UNIT 失败：系统内离线升级接口将不可用（可手工执行 systemctl enable --now $OFFLINE_PATH_UNIT）"
  fi
  return 0
}

install_management_files() {
  local src="$1"
  mkdir -p "$INSTALL_HOME/deploy"
  cp "$src/install.sh" "$INSTALL_HOME/install.sh"
  chmod 755 "$INSTALL_HOME/install.sh" 2>/dev/null || true
  rm -rf "$INSTALL_HOME/deploy/lib" "$INSTALL_HOME/deploy/systemd"
  cp -R "$src/deploy/lib" "$INSTALL_HOME/deploy/lib"
  if [ -f "$INSTALL_HOME/deploy/lib/pip_progress.py" ]; then chmod 755 "$INSTALL_HOME/deploy/lib/pip_progress.py" 2>/dev/null || true; fi
  cp -R "$src/deploy/systemd" "$INSTALL_HOME/deploy/systemd"
  install_offline_upgrade_assets "$src" || log_warn "安装系统内离线升级组件失败（不影响主服务；离线升级接口可能不可用）"
  write_ndrctl_wrapper
  log_info "运维命令已安装: $NDRCTL_PATH（ndrctl status|doctor|backup|restore|upgrade|uninstall）"
}

write_install_manifest() {
  local now installed_at prev_ver prev_build prev_rel
  now="$(ndr_now_utc)"
  installed_at="${INSTALLED_AT:-$now}"
  prev_ver="${OLD_VERSION:-}"
  prev_build="${OLD_BUILD:-}"
  prev_rel="${OLD_RELEASE_DIR:-}"
  ndr_write_json "$STATE_FILE" \
    "product=$NDR_PRODUCT" \
    "installed=true" \
    "version=$REL_VERSION" "build=$REL_BUILD" "build_time=$REL_BUILD_TIME" "git_commit=$REL_GIT_COMMIT" \
    "arch=$ARCH" "mode=$MODE" "install_dir=$INSTALL_HOME" "data_dir=$DATA_DIR" "certs_dir=$CERTS_DIR" "env_file=$ENV_FILE" \
    "https_port=$HTTPS_PORT" "offline=$OFFLINE" "release=$REL_NAME" "release_dir=$REL_DIR" "unit=$NDR_UNIT" "user=$NDR_USER" \
    "installed_at=$installed_at" "updated_at=$now" \
    "previous_version=$prev_ver" "previous_build=$prev_build" "previous_release_dir=$prev_rel"
  chmod 644 "$STATE_FILE" 2>/dev/null || true
  log_info "安装清单已写入: $STATE_FILE"
}

load_state() {
  [ -f "$STATE_FILE" ] || return 1
  STATE_INSTALLED="$(ndr_json_get "$STATE_FILE" installed 'true')"
  MODE="$(ndr_json_get "$STATE_FILE" mode 'native')"
  HTTPS_PORT="$(ndr_json_get "$STATE_FILE" https_port "$NDR_DEFAULT_PORT")"
  DATA_DIR="$(ndr_json_get "$STATE_FILE" data_dir "$INSTALL_HOME/data")"
  CERTS_DIR="$(ndr_json_get "$STATE_FILE" certs_dir "$INSTALL_HOME/deploy/certs")"
  STATE_VERSION="$(ndr_json_get "$STATE_FILE" version '')"
  STATE_BUILD="$(ndr_json_get "$STATE_FILE" build '')"
  STATE_ARCH="$(ndr_json_get "$STATE_FILE" arch "$ARCH")"
  RELEASE_DIR="$(ndr_json_get "$STATE_FILE" release_dir '')"
  INSTALLED_AT="$(ndr_json_get "$STATE_FILE" installed_at '')"
  if [ -n "$DATA_DIR_ARG" ]; then DATA_DIR="${DATA_DIR_ARG%/}"; fi
  return 0
}

require_installed() {
  if [ ! -f "$STATE_FILE" ]; then
    log_error "尚未安装：未找到安装清单 $STATE_FILE（请先执行 install）"
    exit 3
  fi
  load_state
  if [ "$STATE_INSTALLED" != "true" ]; then
    log_error "服务尚未安装或已卸载（install.json installed=$STATE_INSTALLED）；请先执行 install"
    exit 3
  fi
}

# ---- 服务控制（native）----
service_state_native() {
  if systemctl is-active --quiet "$NDR_UNIT" >/dev/null 2>&1; then printf 'active'; else printf 'inactive'; fi
}
stop_service_native() {
  if systemctl is-active --quiet "$NDR_UNIT" >/dev/null 2>&1; then
    run_step "停止服务（$NDR_UNIT）" systemctl stop "$NDR_UNIT" || return 1
  else
    log_info "服务当前未运行（$NDR_UNIT）"
  fi
  return 0
}
start_service_native() {
  run_step "启动服务（$NDR_UNIT）" systemctl start "$NDR_UNIT" || return 1
  return 0
}
restart_service_native() {
  run_step "重启服务（$NDR_UNIT）" systemctl restart "$NDR_UNIT" || return 1
  return 0
}
systemd_install_unit() {
  local action="$1"
  run_logged systemctl daemon-reload || log_warn "systemctl daemon-reload 返回非零"
  run_step "启用开机自启（$NDR_UNIT）" systemctl enable "$NDR_UNIT" || return 1
  if [ "$action" = "restart" ]; then
    restart_service_native || return 1
  else
    start_service_native || return 1
  fi
  return 0
}

# ---- Docker 模式 ----
require_docker() {
  if ! command -v docker >/dev/null 2>&1; then
    log_error "Docker 模式需要 docker，但未找到 docker 命令。"
    log_error "  - openEuler 24.03 在线安装：dnf install -y docker-engine docker-compose-plugin && systemctl enable --now docker"
    log_error "  - 离线环境：先安装 docker-engine 的 rpm；离线安装可使用带 deploy/images/*.tar 的离线包（自动 docker load）"
    log_error "  - 或改用默认原生模式：bash install.sh install（不依赖 Docker）"
    exit 1
  fi
  local compose_out=""
  if docker compose version >/dev/null 2>&1; then
    DOCKER_COMPOSE_CMD="plugin"
    compose_out="$(docker compose version 2>/dev/null || true)"
  elif command -v docker-compose >/dev/null 2>&1; then
    compose_out="$(docker-compose version 2>/dev/null || true)"
    case "$compose_out" in
      *"version 1."*) die "检测到 Docker Compose v1（$compose_out），需要 Compose v2；openEuler: dnf install -y docker-compose-plugin" 1 ;;
    esac
    DOCKER_COMPOSE_CMD="binary"
  else
    die "已找到 docker，但缺少 Docker Compose v2（docker compose 或 docker-compose）。openEuler: dnf install -y docker-compose-plugin；离线环境请安装对应 rpm 后重试" 1
  fi
  if ! docker info >/dev/null 2>&1; then
    die "docker 守护进程未运行或当前用户无权限：systemctl enable --now docker 后重试（需要 root）" 1
  fi
  log_ok "Docker 与 Compose 就绪（$compose_out）"
}

dc() {
  local file="$1"
  shift
  if [ "$DOCKER_COMPOSE_CMD" = "plugin" ]; then
    docker compose -p sulan-ndr --env-file "$ENV_FILE" -f "$file" "$@"
  else
    docker-compose -p sulan-ndr --env-file "$ENV_FILE" -f "$file" "$@"
  fi
}

docker_build_or_load() {
  local rel="$1" ver="$2" arch="$3" img="sulan-ndr:${ver}-${arch}" image_tar="" cand
  if [ -d "$rel/deploy/images" ]; then
    for cand in "$rel/deploy/images/sulan-ndr-${ver}-${arch}-image.tar" "$rel/deploy/images/"*.tar; do
      if [ -f "$cand" ]; then image_tar="$cand"; break; fi
    done
  fi
  if [ -n "$image_tar" ]; then
    log_info "发现离线镜像包，执行 docker load: $image_tar"
    run_step "docker load 镜像: $image_tar" docker load -i "$image_tar" || return 1
    if docker image inspect "$img" >/dev/null 2>&1; then
      log_ok "容器镜像已就绪（离线加载）: $img"
      return 0
    fi
    log_warn "离线镜像已加载但未找到标签 $img；尝试本地构建（离线模式需要本地已有基础镜像 python:3.11-slim-bookworm）"
  elif docker image inspect "$img" >/dev/null 2>&1; then
    log_ok "复用已存在的本地镜像: $img"
    return 0
  fi
  log_info "构建容器镜像: $img（NDR_ARCH=$arch，NDR_OFFLINE=$OFFLINE，上下文 $rel）"
  if ! run_step "docker build 镜像 $img" docker build -t "$img" --build-arg "NDR_ARCH=$arch" --build-arg "NDR_OFFLINE=$OFFLINE" -f "$rel/deploy/Dockerfile" "$rel"; then
    if [ "$OFFLINE" = "1" ]; then
      log_error "离线构建镜像失败：需要本地已有基础镜像 python:3.11-slim-bookworm 与完整 wheelhouse。推荐在有网络的机器执行 scripts/build-release.sh --docker，把 deploy/images/*.tar 随离线包分发后重试。"
    else
      log_error "在线构建镜像失败：请检查网络与 Docker 镜像源（/etc/docker/daemon.json registry-mirrors）"
    fi
    return 1
  fi
  return 0
}

docker_compose_file() {
  local rel="$1" net=""
  net="$(ndr_env_get "$ENV_FILE" NDR_DOCKER_NETWORK 2>/dev/null || true)"
  if [ "$net" = "host" ] && [ -f "$rel/deploy/docker-compose.host.yml" ]; then
    printf '%s' "$rel/deploy/docker-compose.host.yml"
  else
    printf '%s' "$rel/deploy/docker-compose.yml"
  fi
}

docker_up() {
  local rel="$1" file
  file="$(docker_compose_file "$rel")"
  if [ "$file" != "$rel/deploy/docker-compose.yml" ]; then
    log_info "使用 host 网络 compose：$file（NDR_DOCKER_NETWORK=host：HTTPS 使用 NDR_HTTPS_PORT，Syslog 5514 直接监听主机端口）"
  fi
  run_step "启动容器（docker compose up -d）" dc "$file" up -d --no-build
}

docker_down() {
  local rel="$1"
  if [ ! -f "$rel/deploy/docker-compose.yml" ]; then
    log_warn "找不到 compose 文件: $rel/deploy/docker-compose.yml"
    return 1
  fi
  run_step "停止并移除容器（docker compose down）" dc "$rel/deploy/docker-compose.yml" down --remove-orphans
}

docker_state() {
  docker inspect -f '{{.State.Status}}' sulan-ndr-center 2>/dev/null || echo "absent"
}

docker_purge_images() {
  local images img
  images="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep '^sulan-ndr:' || true)"
  if [ -z "$images" ]; then return 0; fi
  while IFS= read -r img; do
    if [ -n "$img" ]; then docker rmi "$img" >/dev/null 2>&1 || true; fi
  done <<EOF
$images
EOF
}

# ---- 备份/恢复 ----
backup_tool() {
  if [ -f "$CURRENT_LINK/deploy/backup.py" ]; then printf '%s' "$CURRENT_LINK/deploy/backup.py"
  elif [ -f "$INSTALL_HOME/deploy/lib/backup.py" ]; then printf '%s' "$INSTALL_HOME/deploy/lib/backup.py"
  else printf '%s' "$SCRIPT_DIR/deploy/backup.py"; fi
}

backup_create() {
  local out="$1" label="${2:-manual}" ver="${3:-}" build="${4:-}" include_pcap="${5:-0}" tool
  tool="$(backup_tool)"
  if [ ! -f "$tool" ]; then
    log_error "找不到 backup.py（$tool）"
    return 1
  fi
  local pcap_note="不含 data/pcap"
  local -a extra=()
  if [ "$include_pcap" = "1" ]; then
    pcap_note="含 data/pcap"
    extra+=(--include-pcap)
  elif [ "$label" = "pre-upgrade" ]; then
    # 升级前备份优先速度：探测当前 backup.py 是否支持压缩级别参数，旧版本兼容不加参数。
    if python3 "$tool" create --help 2>&1 | grep -q -- '--compresslevel'; then
      extra+=(--compresslevel 1)
      pcap_note="$pcap_note，快速压缩 level 1"
    fi
  fi
  local -a dbargs=()
  if [ -f "$ENV_FILE" ] && grep -Eq '^[[:space:]]*(export[[:space:]]+)?NDR_DATABASE_URL=postgres' "$ENV_FILE"; then
    dbargs=(--env-file "$ENV_FILE")
    run_step "创建备份（PostgreSQL pg_dump 自定义归档 + data/ + certs/；$pcap_note）: $out" python3 "$tool" create --data-dir "$DATA_DIR" --certs-dir "$CERTS_DIR" --output "$out" --version "$ver" --build "$build" --label "$label" "${dbargs[@]}" "${extra[@]}"
  else
    run_step "创建备份（PostgreSQL pg_dump 或历史 SQLite 备份 + data/ + certs/；$pcap_note）: $out" python3 "$tool" create --data-dir "$DATA_DIR" --certs-dir "$CERTS_DIR" --output "$out" --version "$ver" --build "$build" --label "$label" "${extra[@]}"
  fi
}

restore_pg_from_backup() {
  # 只把固定成员 backup/postgresql.dump 交给 pg_restore；数据库地址/口令经 env-file 进入子进程。
  local backup="$1" tool
  tool="$(backup_tool)"
  if [ ! -f "$ENV_FILE" ]; then log_warn "缺少运行环境文件，无法定位 PostgreSQL: $ENV_FILE"; return 1; fi
  python3 "$(dirname "$tool")/restore_postgres.py" --archive "$backup" --env-file "$ENV_FILE"
}

restore_db_from_backup() {
  local backup="$1" backup_src tmp
  if [ ! -f "$backup" ]; then
    log_warn "备份文件不存在: $backup"
    return 1
  fi
  tmp="$(mktemp -d)"
  backup_src="$(posix_path "$backup")"
  if tar -tzf "$backup_src" 2>/dev/null | grep -qx 'backup/postgresql.dump'; then
    rm -rf "$tmp"
    restore_pg_from_backup "$backup"
    return $?
  fi
  if ! tar -xzf "$backup_src" -C "$tmp" data/ndr.db 2>/dev/null; then
    rm -rf "$tmp"
    log_warn "备份中不含 data/ndr.db（可能备份时数据库尚未创建），跳过数据库恢复"
    return 0
  fi
  mkdir -p "$DATA_DIR"
  rm -f "$DATA_DIR/ndr.db-wal" "$DATA_DIR/ndr.db-shm" "$DATA_DIR/ndr.db-journal"
  if [ -f "$DATA_DIR/ndr.db" ]; then cp "$DATA_DIR/ndr.db" "$DATA_DIR/ndr.db.pre_rollback.$$" 2>/dev/null || true; fi
  cp "$tmp/data/ndr.db" "$DATA_DIR/ndr.db"
  chown "$NDR_USER:$NDR_USER" "$DATA_DIR/ndr.db" 2>/dev/null || true
  rm -rf "$tmp"
  return 0
}

# =====================================================================
# 子命令：install
# =====================================================================
print_install_summary() {
  local summary_pw=""
  log_ok "安装完成：Sulan NDR $REL_VERSION（构建 $REL_BUILD，git $REL_GIT_COMMIT，架构 $ARCH，模式 $MODE，离线 $OFFLINE）"
  log_info "访问地址: https://<服务器IP>:$HTTPS_PORT/  （自签证书；首次访问需信任或忽略浏览器告警）"
  if [ -f "$ENV_FILE" ]; then summary_pw="$(ndr_env_get "$ENV_FILE" NDR_INITIAL_ADMIN_PASSWORD 2>/dev/null || true)"; fi
  if [ -n "$summary_pw" ]; then
    log_info "初始管理员: admin；初始口令保存在 $ENV_FILE 的 NDR_INITIAL_ADMIN_PASSWORD（文件权限 600，不在此处明文回显；首次登录强制改密）"
  else
    log_info "初始管理员: admin（账号已初始化；$ENV_FILE 未保存初始口令，安装器不会重新生成或写入该键）"
  fi
  log_info "安装目录: $INSTALL_HOME    数据目录: $DATA_DIR    证书目录: $CERTS_DIR"
  log_info "安装清单: $STATE_FILE"
  if [ "$MODE" = "native" ]; then
    log_info "服务管理: systemctl status $NDR_UNIT | journalctl -u $NDR_UNIT -f"
  else
    log_info "容器管理: docker logs -f sulan-ndr-center | docker compose -p sulan-ndr ps"
  fi
  log_info "常用命令: ndrctl status | ndrctl doctor | ndrctl backup | ndrctl restore --latest | ndrctl upgrade --bundle <离线包> | ndrctl uninstall"
  log_info "部署日志: ${NDR_LOG_FILE:-（无）}"
}

cmd_install() {
  MODE="${MODE:-native}"
  case "$MODE" in native|docker) ;; *) die "--mode 仅支持 native 或 docker: $MODE" 2 ;; esac
  check_root
  check_os
  local prev_installed="" state_data_dir="" state_port=""
  if [ -f "$STATE_FILE" ]; then
    prev_installed="$(ndr_json_get "$STATE_FILE" installed 'true')"
    state_data_dir="$(ndr_json_get "$STATE_FILE" data_dir '')"
    state_port="$(ndr_json_get "$STATE_FILE" https_port '')"
    if [ "$prev_installed" = "true" ]; then
      local prev_mode
      prev_mode="$(ndr_json_get "$STATE_FILE" mode 'native')"
      if [ "$MODE_SET" = 1 ] && [ "$MODE" != "$prev_mode" ]; then
        die "已安装为 $prev_mode 模式；切换部署模式请先 uninstall 再 install --mode $MODE" 2
      fi
      log_warn "检测到已安装（版本 $(ndr_json_get "$STATE_FILE" version '?')，模式 $prev_mode）：按幂等重装/升级处理，保留数据、证书、密钥与管理员密码"
      do_upgrade
      return $?
    fi
    log_info "检测到已卸载的安装记录；按全新安装处理（保留已有 data/certs 与备份）"
  fi

  detect_python_for_install
  if [ "$MODE" = "native" ]; then
    install_dependencies
    detect_python_for_install
    check_python_version
  else
    require_docker
    [ -n "$PYTHON_BIN" ] || die "需要 python3 作为安装辅助（openEuler: dnf install -y python3）" 1
  fi

  HTTPS_PORT="${PORT_ARG:-${state_port:-${NDR_DEFAULT_PORT}}}"
  ndr_validate_port "$HTTPS_PORT" || die "--port 非法: $HTTPS_PORT（允许 1-65535）" 2
  if [ -n "$DATA_DIR_ARG" ]; then
    DATA_DIR="$DATA_DIR_ARG"
  elif [ -n "$state_data_dir" ]; then
    DATA_DIR="$state_data_dir"
  else
    DATA_DIR="$INSTALL_HOME/data"
  fi
  case "$DATA_DIR" in /*|[A-Za-z]:/*) ;; *) die "--data-dir 必须为绝对路径: $DATA_DIR" 2 ;; esac
  DATA_DIR="${DATA_DIR%/}"

  mkdir -p "$INSTALL_HOME" "$RELEASES_DIR" "$BACKUPS_DIR" "$CERTS_DIR" "$INSTALL_HOME/.staging"
  resolve_source
  validate_source "$SRC_DIR"
  resolve_build_info "$SRC_DIR"
  log_info "开始安装: Sulan NDR $REL_VERSION（构建 $REL_BUILD，git $REL_GIT_COMMIT，架构 $ARCH，模式 $MODE，离线 $OFFLINE）"

  ensure_user "$NDR_USER"
  ensure_secret
  ensure_certs

  local rel_name="$REL_VERSION-$(date -u +%Y%m%d%H%M%S)"
  if [ -e "$RELEASES_DIR/$rel_name" ]; then rel_name="${rel_name}-$$"; fi
  if ! prepare_release "$SRC_DIR" "$rel_name"; then
    rm -rf "$RELEASES_DIR/$rel_name"
    die "准备发布目录失败（依赖安装或文件复制失败），安装未完成（详见 $NDR_LOG_FILE）" 1
  fi
  INSTALLED_AT=""
  OLD_VERSION=""; OLD_BUILD=""; OLD_RELEASE_DIR=""
  init_env_file fresh
  if [ "$MODE" = "native" ]; then
    if ! prepare_postgres_packages "$REL_DIR"; then
      rm -rf "$REL_DIR"
      die "PostgreSQL/TimescaleDB 自动安装失败，安装未完成；请按上方线索修复或准备离线数据库包后重试" 1
    fi
    if ! provision_database_native "$REL_DIR"; then
      rm -rf "$REL_DIR"
      die "PostgreSQL/TimescaleDB 准备失败：请先安装并启动 PostgreSQL，安装 timescaledb 扩展包、设置 shared_preload_libraries=timescaledb 后重启；详见 docs/DEPLOYMENT.md" 1
    fi
    if ! migrate_legacy_sqlite "$REL_DIR"; then
      rm -rf "$REL_DIR"
      die "遗留 SQLite 数据迁移失败（原库未改动）；修复后重试" 1
    fi
    if ! run_db_migrate "$REL_DIR"; then
      rm -rf "$REL_DIR"
      die "数据库初始化/兼容迁移失败，安装未完成（详见 $NDR_LOG_FILE）" 1
    fi
  fi
  mkdir -p "$DATA_DIR"
  chown -R "$NDR_USER:$NDR_USER" "$DATA_DIR" "$REL_DIR" "$CERTS_DIR" "$ENV_FILE" 2>/dev/null || log_warn "chown 失败（测试/受限环境可忽略）"
  install_management_files "$SRC_DIR"
  if [ "$MODE" = "docker" ]; then
    if ! docker_build_or_load "$REL_DIR" "$REL_VERSION" "$ARCH"; then
      die "容器镜像准备失败，安装未完成" 1
    fi
  fi
  switch_current "$REL_DIR"
  write_install_manifest
  if [ "$MODE" = "native" ]; then
    render_unit_to_system "$SRC_DIR" || die "写入 systemd 单元失败" 1
    if ! systemd_install_unit start; then
      log_error "systemd 服务启动失败；排查：systemctl status $NDR_UNIT；journalctl -u $NDR_UNIT -n 100 --no-pager"
      exit 4
    fi
  else
    if ! docker_up "$REL_DIR"; then
      log_error "容器启动失败；排查：docker logs sulan-ndr-center --tail 100"
      exit 4
    fi
  fi
  if ! ndr_health_check "$HTTPS_PORT" "$REL_VERSION" || ! ndr_check_version "$HTTPS_PORT" "$REL_VERSION"; then
    log_error "服务启动后健康检查/版本校验失败"
    if [ "$MODE" = "native" ]; then
      log_error "排查：systemctl status $NDR_UNIT；journalctl -u $NDR_UNIT -n 100 --no-pager；部署日志 $NDR_LOG_FILE"
    else
      log_error "排查：docker logs sulan-ndr-center --tail 100；部署日志 $NDR_LOG_FILE"
    fi
    exit 4
  fi
  prune_releases 5 || true
  print_install_summary
  return 0
}

# =====================================================================
# 子命令：upgrade
# =====================================================================
restart_old_service() {
  if [ "$MODE" = "native" ]; then
    restart_service_native
  else
    docker_up "$OLD_RELEASE_DIR"
  fi
}

upgrade_rollback() {
  local backup_file="$1" old_env_copy="$2" old_state_copy="$3" old_rel="$4" old_port="$5" reason="$6"
  log_warn "开始回滚到旧版本（原因：$reason）"
  if [ -f "$old_env_copy" ]; then cp "$old_env_copy" "$ENV_FILE"; chmod 600 "$ENV_FILE" 2>/dev/null || true; fi
  if [ -f "$old_state_copy" ]; then cp "$old_state_copy" "$STATE_FILE"; fi
  HTTPS_PORT="$old_port"
  MODE="$(ndr_json_get "$STATE_FILE" mode 'native')"
  local old_ok=1
  if [ "$MODE" = "native" ]; then
    if ! restore_db_from_backup "$backup_file"; then
      log_error "数据库从备份恢复失败（备份：$backup_file）"
      old_ok=0
    fi
  elif tar -tzf "$backup_file" 2>/dev/null | grep -qx 'backup/postgresql.dump'; then
    if ! restore_pg_from_backup "$backup_file"; then log_error "PostgreSQL（Docker）回滚失败: $backup_file"; old_ok=0; fi
  fi
  if ! switch_current "$old_rel"; then
    log_error "切换 current 到旧版本失败: $old_rel"
    old_ok=0
  fi
  if [ "$MODE" = "native" ]; then
    if ! render_unit_to_system "$old_rel"; then old_ok=0; fi
    run_logged systemctl daemon-reload || true
    run_logged systemctl enable "$NDR_UNIT" || true
    if ! restart_service_native; then old_ok=0; fi
    if ! ndr_health_check "$old_port" "$OLD_VERSION"; then old_ok=0; fi
    if ! ndr_check_version "$old_port" "$OLD_VERSION"; then old_ok=0; fi
  else
    if ! docker_up "$old_rel"; then old_ok=0; fi
    if ! ndr_health_check "$old_port" "$OLD_VERSION"; then old_ok=0; fi
    if ! ndr_check_version "$old_port" "$OLD_VERSION"; then old_ok=0; fi
  fi
  if [ -n "${REL_DIR:-}" ] && [ "$REL_DIR" != "$old_rel" ] && [ -d "$REL_DIR" ]; then rm -rf "$REL_DIR"; fi
  rm -f "$old_env_copy" "$old_state_copy"
  if [ "$old_ok" = 1 ]; then
    log_ok "回滚成功：已恢复 $OLD_VERSION（构建 $OLD_BUILD）并重新通过健康检查；数据已从备份恢复"
    log_info "备份文件保留于: $backup_file"
    exit 1
  fi
  log_error "回滚后旧版本仍未通过健康检查！请人工介入。"
  log_error "备份：$backup_file；旧版本发布目录：$old_rel；部署日志：$NDR_LOG_FILE"
  exit 5
}

upgrade_success() {
  local backup_file="$1" old_env_copy="$2" old_state_copy="$3" fver=""
  rm -f "$old_env_copy" "$old_state_copy"
  if [ -f "$CURRENT_LINK/frontend/dist/version.json" ]; then fver="$(tr -d '\n' < "$CURRENT_LINK/frontend/dist/version.json" 2>/dev/null || true)"; fi
  log_ok "升级完成：$OLD_VERSION → $REL_VERSION（构建 $REL_BUILD，git $REL_GIT_COMMIT，架构 $ARCH，模式 $MODE）"
  log_info "版本差异："
  log_info "  版本: $OLD_VERSION → $REL_VERSION"
  log_info "  构建: $OLD_BUILD → $REL_BUILD"
  log_info "  /version（新版）: $(ndr_fetch_version "$HTTPS_PORT")"
  log_info "  前端版本信息: ${fver:-（无 version.json）}"
  log_info "  安装清单: $STATE_FILE（version=$REL_VERSION build=$REL_BUILD）"
  log_info "升级前备份（回滚点）: $backup_file"
  log_info "旧版本发布目录保留: $OLD_RELEASE_DIR"
  log_info "数据目录、证书、密钥与管理员密码保持不变；访问地址: https://<服务器IP>:$HTTPS_PORT/"
  if [ "$MODE" = "native" ]; then
    log_info "如需恢复升级前数据：ndrctl restore $backup_file（自动做安全备份并重启）"
  fi
  prune_releases 5 || true
  prune_backups "$BACKUPS_DIR" "$(backup_tool)" "$backup_file" || true
  log_info "部署日志: ${NDR_LOG_FILE:-（无）}"
}

do_upgrade() {
  require_installed
  local old_mode="$MODE"
  if [ "$MODE_SET" = 1 ] && [ "$MODE" != "$old_mode" ]; then
    die "已安装为 $old_mode 模式；切换部署模式请先 uninstall 再 install --mode $MODE" 2
  fi
  MODE="$old_mode"
  if [ -n "$DATA_DIR_ARG" ] && [ "${DATA_DIR_ARG%/}" != "$DATA_DIR" ]; then
    die "--data-dir（$DATA_DIR_ARG）与已安装数据目录（$DATA_DIR）不一致；升级不支持迁移数据目录，请先备份并手工迁移" 2
  fi
  OLD_VERSION="$STATE_VERSION"
  OLD_BUILD="$STATE_BUILD"
  OLD_RELEASE_DIR="$RELEASE_DIR"
  if [ ! -d "$OLD_RELEASE_DIR" ] && [ -d "$CURRENT_LINK" ]; then
    OLD_RELEASE_DIR="$(readlink -f "$CURRENT_LINK" 2>/dev/null || echo "$CURRENT_LINK")"
  fi
  if [ ! -d "$OLD_RELEASE_DIR" ]; then
    die "找不到旧版本发布目录（$OLD_RELEASE_DIR），无法升级/回滚；请检查安装完整性" 1
  fi
  local old_port="$HTTPS_PORT"
  if [ -n "$PORT_ARG" ]; then
    ndr_validate_port "$PORT_ARG" || die "--port 非法: $PORT_ARG（允许 1-65535）" 2
    HTTPS_PORT="$PORT_ARG"
  fi
  check_root
  check_os
  detect_python_for_install
  if [ "$MODE" = "native" ]; then
    install_dependencies upgrade
    detect_python_for_install
    check_python_version
  else
    require_docker
    [ -n "$PYTHON_BIN" ] || die "需要 python3 作为安装辅助" 1
  fi
  resolve_source
  validate_source "$SRC_DIR"
  resolve_build_info "$SRC_DIR"
  log_info "开始升级: $OLD_VERSION（构建 $OLD_BUILD） → $REL_VERSION（构建 $REL_BUILD），架构 $ARCH，模式 $MODE，离线 $OFFLINE"
  ensure_user "$NDR_USER"
  ensure_secret
  ensure_certs

  # 1. 升级准备阶段（旧服务保持在线）：升级前备份与新版本发布目录并行执行。
  #    - 备份为 SQLite 在线热备（WAL 合并）+ data/（默认排除 pcap）+ certs/，pre-upgrade 使用快速压缩；
  #    - 发布准备（解包/复制/venv/pip 或镜像）不再占用服务停机窗口。
  mkdir -p "$BACKUPS_DIR"
  local ts backup_file old_env_copy old_state_copy rel_name backup_pid backup_rc=0 prepare_rc=0
  ts="$(date -u +%Y%m%d-%H%M%S)"
  backup_file="$BACKUPS_DIR/pre_upgrade_${OLD_VERSION}_${ts}.tar.gz"
  old_env_copy="$BACKUPS_DIR/.env_pre_upgrade_$$"
  old_state_copy="$BACKUPS_DIR/.state_pre_upgrade_$$"
  cp "$ENV_FILE" "$old_env_copy" 2>/dev/null || true
  cp "$STATE_FILE" "$old_state_copy"
  INSTALLED_AT="$(ndr_json_get "$old_state_copy" installed_at "$(ndr_now_utc)")"

  backup_create "$backup_file" "pre-upgrade" "$OLD_VERSION" "$OLD_BUILD" &
  backup_pid=$!
  rel_name="$REL_VERSION-$ts"
  if [ -e "$RELEASES_DIR/$rel_name" ]; then rel_name="$rel_name-$$"; fi
  log_info "并行准备升级（旧服务保持运行）：升级前备份 PID=$backup_pid；准备新版本发布目录 $rel_name"
  if ! prepare_release "$SRC_DIR" "$rel_name"; then
    prepare_rc=1
  elif [ "$MODE" = "docker" ]; then
    if ! docker_build_or_load "$REL_DIR" "$REL_VERSION" "$ARCH"; then prepare_rc=1; fi
  fi
  if ! wait "$backup_pid"; then backup_rc=1; fi
  if [ "$backup_rc" != 0 ] || [ "$prepare_rc" != 0 ]; then
    if [ "$prepare_rc" != 0 ]; then rm -rf "$RELEASES_DIR/$rel_name"; fi
    rm -f "$old_env_copy" "$old_state_copy"
    if [ "$backup_rc" != 0 ]; then
      log_error "升级前备份失败，已中止升级；旧服务未停止、旧版本与数据未改动（备份: $backup_file）"
    else
      log_ok "升级前备份已创建: $backup_file"
      log_error "准备新版本发布目录失败（依赖安装/文件复制/镜像准备失败）；旧服务未停止、旧版本未改动"
    fi
    exit 1
  fi
  log_ok "升级前备份已创建: $backup_file"

  # 2. 停止旧服务：停机窗口从这里开始，仅覆盖切换、数据库迁移、启动与健康检查。
  if [ "$MODE" = "native" ]; then
    if ! stop_service_native; then
      log_error "停止旧服务失败，升级中止（新版本发布目录已清理）"
      rm -rf "$RELEASES_DIR/$rel_name"
      rm -f "$old_env_copy" "$old_state_copy"
      exit 1
    fi
  else
    docker_down "$OLD_RELEASE_DIR" || log_warn "docker compose down 返回非零（继续）"
  fi

  # 3. 写入新环境变量（T59：仅缺管理员时生成/写入初始口令；已删除的键保持不存在）
  #    随后执行数据库兼容迁移（native；docker 由容器启动时初始化）
  init_env_file upgrade
  if [ "$MODE" = "native" ]; then
    if ! prepare_postgres_packages "$REL_DIR"; then
      upgrade_rollback "$backup_file" "$old_env_copy" "$old_state_copy" "$OLD_RELEASE_DIR" "$old_port" "PostgreSQL/TimescaleDB 自动安装或预加载失败"
    fi
    if ! provision_database_native "$REL_DIR"; then
      upgrade_rollback "$backup_file" "$old_env_copy" "$old_state_copy" "$OLD_RELEASE_DIR" "$old_port" "PostgreSQL/TimescaleDB 准备失败"
    fi
    if ! migrate_legacy_sqlite "$REL_DIR"; then
      upgrade_rollback "$backup_file" "$old_env_copy" "$old_state_copy" "$OLD_RELEASE_DIR" "$old_port" "SQLite→PostgreSQL 数据迁移失败"
    fi
    if ! run_db_migrate "$REL_DIR"; then
      log_error "数据库兼容迁移失败，回滚到旧版本 $OLD_VERSION"
      upgrade_rollback "$backup_file" "$old_env_copy" "$old_state_copy" "$OLD_RELEASE_DIR" "$old_port" "数据库兼容迁移失败"
    fi
  fi

  # 4. 切换 current / 写入清单 / 启动（新镜像已在准备阶段完成）
  switch_current "$REL_DIR"
  write_install_manifest
  install_management_files "$SRC_DIR" || log_warn "更新运维脚本失败（继续）"
  local started=0
  if [ "$MODE" = "native" ]; then
    render_unit_to_system "$SRC_DIR" || true
    run_logged systemctl daemon-reload || true
    run_logged systemctl enable "$NDR_UNIT" || true
    if restart_service_native; then started=1; fi
  else
    if docker_up "$REL_DIR"; then started=1; fi
  fi

  # 7. 健康检查 + 版本一致性校验
  if [ "$started" = 1 ] && ndr_health_check "$HTTPS_PORT" "$REL_VERSION" && ndr_check_version "$HTTPS_PORT" "$REL_VERSION"; then
    upgrade_success "$backup_file" "$old_env_copy" "$old_state_copy"
    return 0
  fi
  log_error "新版本启动或健康检查失败，准备自动回滚"
  upgrade_rollback "$backup_file" "$old_env_copy" "$old_state_copy" "$OLD_RELEASE_DIR" "$old_port" "新版本启动或健康检查失败"
}

cmd_upgrade() {
  do_upgrade
}

# =====================================================================
# 子命令：uninstall
# =====================================================================
cmd_uninstall() {
  if [ ! -f "$STATE_FILE" ]; then
    log_error "未检测到安装（找不到 $STATE_FILE）；无需卸载"
    exit 3
  fi
  check_root
  load_state
  local was_installed="$STATE_INSTALLED"
  if [ "$was_installed" = "true" ]; then
    log_info "开始卸载：版本 $STATE_VERSION（模式 $MODE）"
    if [ "$MODE" = "native" ]; then
      if command -v systemctl >/dev/null 2>&1; then
        # T75：先停止离线升级队列监听并清理未处理触发标记，避免卸载后残留升级作业
        run_logged systemctl disable --now "$OFFLINE_PATH_UNIT" || log_warn "停用 $OFFLINE_PATH_UNIT 返回非零（继续）"
        run_logged systemctl stop "$OFFLINE_SERVICE_UNIT" || true
        run_logged systemctl disable --now "$NDR_UNIT" || log_warn "systemctl disable --now 返回非零（继续）"
        run_logged systemctl stop "$NDR_UNIT" || true
      fi
      rm -f "$UPGRADE_DIR"/queue/*.trigger 2>/dev/null || true
      rm -f "$OFFLINE_PATH_UNIT_PATH" "$OFFLINE_SERVICE_UNIT_PATH"
    else
      if command -v docker >/dev/null 2>&1; then
        DOCKER_COMPOSE_CMD=""
        if docker compose version >/dev/null 2>&1; then
          DOCKER_COMPOSE_CMD="plugin"
        elif command -v docker-compose >/dev/null 2>&1; then
          if docker-compose version 2>/dev/null | grep -q 'version v2'; then DOCKER_COMPOSE_CMD="binary"; fi
        fi
        if [ -n "$DOCKER_COMPOSE_CMD" ] && docker info >/dev/null 2>&1; then
          docker_down "$CURRENT_LINK" || log_warn "docker compose down 返回非零（容器可能已停止）"
        else
          log_warn "Docker/Compose 不可用，跳过容器停止（数据在宿主机目录中，不受影响）"
        fi
      else
        log_warn "未找到 docker，跳过容器停止（数据在宿主机目录中，不受影响）"
      fi
    fi
    rm -f "$UNIT_PATH"
    if command -v systemctl >/dev/null 2>&1; then run_logged systemctl daemon-reload || true; fi
    rm -f "$NDRCTL_PATH" "$ENV_FILE"
    rm -rf "$RELEASES_DIR" "$CURRENT_LINK" "$INSTALL_HOME/.staging"
    ndr_write_json "$STATE_FILE" "installed=false" "uninstalled_at=$(ndr_now_utc)"
    log_ok "已停止并移除 systemd 服务/容器、启动命令与程序文件（系统软件包未删除）"
  else
    log_info "程序已处于卸载状态，继续处理保留内容"
  fi

  if [ "$PURGE" = 1 ]; then
    confirm_or_die "将彻底删除：数据目录 $DATA_DIR、证书目录 $CERTS_DIR、备份目录 $BACKUPS_DIR、安装目录 $INSTALL_HOME 以及系统用户 $NDR_USER；此操作不可恢复。是否继续？"
    if [ "$MODE" = "docker" ] && command -v docker >/dev/null 2>&1; then docker_purge_images || true; fi
    rm -rf "$DATA_DIR" "$CERTS_DIR" "$BACKUPS_DIR" "$INSTALL_HOME"
    if id -u "$NDR_USER" >/dev/null 2>&1; then
      userdel "$NDR_USER" >/dev/null 2>&1 || log_warn "删除系统用户 $NDR_USER 失败，请手工执行: userdel $NDR_USER"
    fi
    log_ok "已彻底卸载：程序、systemd 单元、数据、证书、备份、安装目录与系统用户均已清理（系统软件包保持不动）"
    return 0
  fi

  log_ok "卸载完成（默认策略：保留数据与证书）"
  log_info "保留（未删除）的内容："
  local p
  for p in "$DATA_DIR" "$CERTS_DIR" "$BACKUPS_DIR"; do
    if [ -e "$p" ]; then log_info "  - $p"; fi
  done
  if id -u "$NDR_USER" >/dev/null 2>&1; then log_info "  - 系统用户: $NDR_USER"; fi
  if [ "$MODE" = "docker" ] && command -v docker >/dev/null 2>&1; then
    local imgs
    imgs="$(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep '^sulan-ndr:' || true)"
    if [ -n "$imgs" ]; then log_info "  - Docker 镜像: $(printf '%s' "$imgs" | tr '\n' ' ')"; fi
  fi
  if [ -f "$INSTALL_HOME/install.sh" ]; then
    log_info "保留卸载管理脚本与安装清单；彻底清理数据/证书/备份并删除 ndr 用户：bash $INSTALL_HOME/install.sh uninstall --purge --yes"
  fi
  return 0
}

# =====================================================================
# 子命令：status / restart / backup / restore
# =====================================================================
cmd_status() {
  if [ ! -f "$STATE_FILE" ]; then
    log_error "未安装（找不到安装清单 $STATE_FILE）"
    exit 3
  fi
  load_state
  _ndr_emit "产品: $NDR_PRODUCT"
  if [ "$STATE_INSTALLED" != "true" ]; then
    _ndr_emit "状态: 已卸载（数据/证书可能保留；可使用 install 重新安装或 uninstall --purge 彻底清理）"
    local p
    for p in "$DATA_DIR" "$CERTS_DIR" "$BACKUPS_DIR"; do
      if [ -e "$p" ]; then _ndr_emit "  保留: $p"; fi
    done
    exit 3
  fi
  local healthy=1 prev svc_state body api_ver rel_ver link_target git_commit offline build_time
  git_commit="$(ndr_json_get "$STATE_FILE" git_commit '')"
  build_time="$(ndr_json_get "$STATE_FILE" build_time '')"
  offline="$(ndr_json_get "$STATE_FILE" offline '0')"
  prev="$(ndr_json_get "$STATE_FILE" previous_version '')"
  _ndr_emit "状态: 已安装"
  _ndr_emit "版本: $STATE_VERSION（构建 $STATE_BUILD，构建时间 $build_time，git $git_commit，架构 $STATE_ARCH）"
  _ndr_emit "模式: $MODE    离线安装: $offline"
  _ndr_emit "安装目录: $INSTALL_HOME    数据目录: $DATA_DIR    证书目录: $CERTS_DIR"
  _ndr_emit "HTTPS 端口: $HTTPS_PORT"
  _ndr_emit "安装时间: $(ndr_json_get "$STATE_FILE" installed_at '')    更新时间: $(ndr_json_get "$STATE_FILE" updated_at '')"
  if [ -n "$prev" ]; then _ndr_emit "上一版本: $prev"; fi
  if [ "$MODE" = "native" ]; then
    svc_state="$(service_state_native)"
    _ndr_emit "服务（systemd $NDR_UNIT）: $svc_state"
  else
    svc_state="$(docker_state)"
    _ndr_emit "容器（sulan-ndr-center）: $svc_state"
  fi
  body="$(ndr_curl "https://127.0.0.1:$HTTPS_PORT/api/v1/health")"
  if [ -n "$body" ]; then
    _ndr_emit "健康检查: $body"
  else
    _ndr_emit "健康检查: 失败（https://127.0.0.1:$HTTPS_PORT/api/v1/health 无响应）"
    healthy=0
  fi
  api_ver="$(ndr_fetch_version "$HTTPS_PORT")"
  if [ -n "$api_ver" ]; then
    _ndr_emit "版本接口: $api_ver"
    if ! printf '%s' "$api_ver" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"$STATE_VERSION\""; then
      _ndr_emit "版本一致性: 不一致（安装清单 $STATE_VERSION 与 /api/v1/version 不符）"
      healthy=0
    fi
    if ! printf '%s' "$api_ver" | grep -q "\"build\"[[:space:]]*:[[:space:]]*\"$STATE_BUILD\""; then
      _ndr_emit "构建一致性: 不一致（安装清单 $STATE_BUILD 与 /api/v1/version 不符）"
      healthy=0
    fi
  else
    _ndr_emit "版本接口: 无法访问"
    healthy=0
  fi
  rel_ver="$(cat "$CURRENT_LINK/VERSION" 2>/dev/null | tr -d ' \r\n' || true)"
  link_target="$(readlink -f "$CURRENT_LINK" 2>/dev/null || echo "$CURRENT_LINK")"
  _ndr_emit "当前发布: ${rel_ver:-?}（$CURRENT_LINK -> $link_target）"
  if [ -n "$rel_ver" ] && [ "$rel_ver" != "$STATE_VERSION" ]; then
    _ndr_emit "发布版本一致性: 不一致（current/VERSION=$rel_ver，安装清单=$STATE_VERSION）"
    healthy=0
  fi
  if [ "$healthy" = 1 ]; then
    _ndr_emit "总体: 运行正常"
    exit 0
  fi
  _ndr_emit "总体: 存在异常（可执行 ndrctl doctor 查看详情）"
  exit 1
}

cmd_restart() {
  require_installed
  check_root
  if [ "$MODE" = "native" ]; then
    if ! restart_service_native; then log_error "服务重启失败"; exit 4; fi
  else
    require_docker
    if ! docker_up "$CURRENT_LINK"; then log_error "容器重启失败"; exit 4; fi
  fi
  if ndr_health_check "$HTTPS_PORT" "$STATE_VERSION" && ndr_check_version "$HTTPS_PORT" "$STATE_VERSION"; then
    log_ok "服务已重启并通过健康检查（版本 $STATE_VERSION）"
    return 0
  fi
  log_error "服务重启后健康检查/版本校验失败"
  exit 4
}

cmd_backup() {
  require_installed
  mkdir -p "$BACKUPS_DIR"
  local out
  out="$BACKUPS_DIR/backup_${STATE_VERSION}_$(date -u +%Y%m%d-%H%M%S).tar.gz"
  if ! backup_create "$out" "manual" "$STATE_VERSION" "$STATE_BUILD" "$INCLUDE_PCAP"; then
    exit 1
  fi
  log_ok "备份完成: $out"
  prune_backups "$BACKUPS_DIR" "$(backup_tool)" "$out" || true
  return 0
}

cmd_restore() {
  require_installed
  check_root
  local archive=""
  if [ "$RESTORE_LATEST" = 1 ]; then
    archive="$(ls -1t "$BACKUPS_DIR"/*.tar.gz 2>/dev/null | head -1 || true)"
    [ -n "$archive" ] || die "没有可用备份（目录: $BACKUPS_DIR）" 1
  elif [ -n "$RESTORE_ARCHIVE" ]; then
    archive="$RESTORE_ARCHIVE"
    [ -f "$archive" ] || die "备份文件不存在: $archive" 2
  else
    die "restore 需要 <备份文件> 或 --latest（例：install.sh restore backups/backup_1.0.0_xxxx.tar.gz 或 install.sh restore --latest --yes）" 2
  fi
  local tool
  tool="$(backup_tool)"
  if ! python3 "$tool" inspect "$archive" >/dev/null 2>&1; then
    die "备份文件无效或损坏: $archive" 2
  fi
  local archive_src
  archive_src="$(posix_path "$archive")"
  if tar -tzf "$archive_src" 2>/dev/null | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
    die "备份包包含不安全路径（绝对路径或 ..），拒绝恢复: $archive" 2
  fi
  confirm_or_die "将用备份 $archive 覆盖当前数据目录（$DATA_DIR）与证书目录（$CERTS_DIR），并重启服务。是否继续？"
  # 排除 PCAP 的新包（manifest.excluded_pcap=true）走合并恢复，保留未入包的 data/pcap；
  # 旧的全量包（manifest 无该字段）仍是整目录替换。具体判定在解包后按 manifest 进行。
  if [ "$MODE" = "native" ]; then
    stop_service_native || exit 1
  else
    docker_down "$CURRENT_LINK" || log_warn "docker compose down 返回非零（继续）"
  fi
  local safety
  safety="$BACKUPS_DIR/pre_restore_$(date -u +%Y%m%d-%H%M%S).tar.gz"
  if ! backup_create "$safety" "pre-restore" "$STATE_VERSION" "$STATE_BUILD"; then
    log_error "恢复前安全备份失败，已中止恢复"
    if [ "$MODE" = "native" ]; then start_service_native || true; else docker_up "$CURRENT_LINK" || true; fi
    exit 1
  fi
  local tmp
  tmp="$(mktemp -d)"
  if ! tar -xzf "$archive_src" -C "$tmp" 2>/dev/null || [ ! -d "$tmp/data" ]; then
    rm -rf "$tmp"
    log_error "解包备份失败或备份缺少 data/: $archive"
    if [ "$MODE" = "native" ]; then start_service_native || true; else docker_up "$CURRENT_LINK" || true; fi
    exit 1
  fi
  local ts old_data old_certs
  ts="$(date -u +%Y%m%d-%H%M%S)"
  old_data="${DATA_DIR}.pre_restore_${ts}"
  old_certs="${CERTS_DIR}.pre_restore_${ts}"
  local partial=0
  if [ -f "$tmp/manifest.json" ] && python3 -c 'import json,sys; m=json.load(open(sys.argv[1], encoding="utf-8")); raise SystemExit(0 if isinstance(m, dict) and m.get("excluded_pcap") is True else 1)' "$tmp/manifest.json" 2>/dev/null; then
    partial=1
  fi
  rm -rf "$old_data" "$old_certs"
  if [ -d "$DATA_DIR" ]; then mv "$DATA_DIR" "$old_data"; fi
  mkdir -p "$DATA_DIR"
  if [ "$partial" = 1 ] && [ -d "$old_data" ]; then
    # 合并恢复：只替换归档 data/ 里实际存在的顶层项；未入包项（如 pcap）从 old_data 移入新数据目录，
    # 不复制、不删除。归档带数据库快照时，旧库的 WAL/SHM/journal 留在 old_data 随回滚恢复，不并入新库。
    local ent base
    for ent in "$old_data"/* "$old_data"/.[!.]* "$old_data"/..?*; do
      [ -e "$ent" ] || [ -L "$ent" ] || continue
      base="${ent##*/}"
      if [ -e "$tmp/data/ndr.db" ]; then
        case "$base" in ndr.db-wal|ndr.db-shm|ndr.db-journal) continue ;; esac
      fi
      if [ ! -e "$tmp/data/$base" ] && [ ! -L "$tmp/data/$base" ]; then
        mv "$ent" "$DATA_DIR/$base"
      fi
    done
  fi
  cp -R "$tmp/data/." "$DATA_DIR/"
  if [ -d "$tmp/certs" ]; then
    if [ -d "$CERTS_DIR" ]; then mv "$CERTS_DIR" "$old_certs"; fi
    mkdir -p "$CERTS_DIR"
    cp -R "$tmp/certs/." "$CERTS_DIR/"
  fi
  chown -R "$NDR_USER:$NDR_USER" "$DATA_DIR" "$CERTS_DIR" 2>/dev/null || true
  # PostgreSQL 备份：在服务停止时恢复数据库；不含 SQLite 快照，data/ 的 PCAP 等仍照常恢复。
  if [ -f "$tmp/backup/postgresql.dump" ] && tar -tzf "$archive_src" 2>/dev/null | grep -qx 'backup/postgresql.dump'; then
    if ! restore_pg_from_backup "$archive"; then
      log_error "PostgreSQL 数据恢复失败；尝试回退到恢复前安全备份: $safety"
      restore_pg_from_backup "$safety" || log_error "PostgreSQL 回滚失败，需人工使用 $safety 恢复；服务不会启动"
      rm -rf "$DATA_DIR"; if [ -d "$old_data" ]; then mv "$old_data" "$DATA_DIR"; fi
      if [ -d "$old_certs" ]; then rm -rf "$CERTS_DIR"; mv "$old_certs" "$CERTS_DIR"; fi
      rm -rf "$tmp"
      if [ "$MODE" = "native" ]; then start_service_native || true; else docker_up "$CURRENT_LINK" || true; fi
      exit 1
    fi
  fi
  local started=0
  if [ "$MODE" = "native" ]; then
    if start_service_native; then started=1; fi
  else
    if docker_up "$CURRENT_LINK"; then started=1; fi
  fi
  if [ "$started" = 1 ] && ndr_health_check "$HTTPS_PORT" "$STATE_VERSION" && ndr_check_version "$HTTPS_PORT" "$STATE_VERSION"; then
    rm -rf "$tmp" "$old_data" "$old_certs"
    prune_backups "$BACKUPS_DIR" "$tool" "$safety" "$archive" || true
    log_ok "恢复完成：$archive（恢复前安全备份: $safety）"
    return 0
  fi
  log_error "恢复后健康检查失败，回退到恢复前的数据与证书"
  if [ "$MODE" = "native" ]; then stop_service_native || true; else docker_down "$CURRENT_LINK" || true; fi
  if [ -f "$tmp/backup/postgresql.dump" ]; then
    restore_pg_from_backup "$safety" || log_error "PostgreSQL 回滚失败，需人工使用 $safety 恢复"
  fi
  if [ "$partial" = 1 ] && [ -d "$old_data" ] && [ -d "$DATA_DIR" ]; then
    # 合并恢复时从 old_data 移出的未入包项（如 pcap）先移回 old_data，回滚才不会丢数据。
    local ent base
    for ent in "$DATA_DIR"/* "$DATA_DIR"/.[!.]* "$DATA_DIR"/..?*; do
      [ -e "$ent" ] || [ -L "$ent" ] || continue
      base="${ent##*/}"
      case "$base" in ndr.db-wal|ndr.db-shm|ndr.db-journal) continue ;; esac
      if [ ! -e "$tmp/data/$base" ] && [ ! -L "$tmp/data/$base" ]; then
        mv "$ent" "$old_data/$base"
      fi
    done
  fi
  rm -rf "$DATA_DIR"
  if [ -d "$old_data" ]; then mv "$old_data" "$DATA_DIR"; fi
  if [ -d "$old_certs" ]; then rm -rf "$CERTS_DIR"; mv "$old_certs" "$CERTS_DIR"; fi
  if [ "$MODE" = "native" ]; then start_service_native || true; else docker_up "$CURRENT_LINK" || true; fi
  ndr_health_check "$HTTPS_PORT" "$STATE_VERSION" || log_warn "回退后健康检查仍未通过，请人工检查"
  rm -rf "$tmp"
  log_error "恢复失败，已回退到恢复前状态；安全备份: $safety"
  exit 1
}

# =====================================================================
# 子命令：doctor
# =====================================================================
cmd_doctor() {
  if [ ! -f "$STATE_FILE" ]; then
    log_error "未安装（找不到安装清单 $STATE_FILE）"
    exit 3
  fi
  load_state
  local pass=0 warn=0 fail=0
  _doc_ok() { pass=$((pass + 1)); _ndr_emit "[PASS] $*"; }
  _doc_warn() { warn=$((warn + 1)); _ndr_emit "[WARN] $*"; }
  _doc_fail() { fail=$((fail + 1)); _ndr_emit "[FAIL] $*"; }

  _ndr_emit "== 溯澜 NDR doctor =="
  if [ "$STATE_INSTALLED" = "true" ]; then
    _doc_ok "安装清单存在且状态为已安装: $STATE_FILE"
  else
    _doc_fail "安装状态为未安装/已卸载（installed=$STATE_INSTALLED）"
  fi
  local osname=""
  osname="$(ndr_os_field PRETTY_NAME || true)"
  if ndr_os_is_openeuler; then
    _doc_ok "操作系统: ${osname:-openEuler 24.03 LTS}（openEuler 24.03 LTS）"
  else
    _doc_warn "操作系统: ${osname:-未知}（目标为 openEuler 24.03 LTS；其他系统未验证）"
  fi
  _doc_ok "CPU 架构: $ARCH（支持 x86_64 / aarch64，已匹配 wheelhouse 架构目录）"
  _doc_ok "部署模式: $MODE    安装目录: $INSTALL_HOME    数据目录: $DATA_DIR    证书目录: $CERTS_DIR"

  local rel_ver="" manifest_ver="$STATE_VERSION" env_build="" fver_json=""
  rel_ver="$(cat "$CURRENT_LINK/VERSION" 2>/dev/null | tr -d ' \r\n' || true)"
  if [ -n "$rel_ver" ] && [ "$rel_ver" = "$manifest_ver" ]; then
    _doc_ok "版本一致: current/VERSION = 安装清单 version = $rel_ver"
  else
    _doc_fail "版本不一致: current/VERSION=${rel_ver:-缺失} 安装清单=$manifest_ver"
  fi
  env_build="$(ndr_env_get "$ENV_FILE" NDR_BUILD || true)"
  if [ "$env_build" = "$STATE_BUILD" ]; then
    _doc_ok "构建号一致: ndr.env NDR_BUILD = 安装清单 build = $STATE_BUILD"
  else
    _doc_fail "构建号不一致: ndr.env=${env_build:-缺失} 安装清单=$STATE_BUILD"
  fi
  if [ -f "$CURRENT_LINK/frontend/dist/index.html" ]; then
    _doc_ok "预构建前端存在: $CURRENT_LINK/frontend/dist/index.html"
    if [ -f "$CURRENT_LINK/frontend/dist/version.json" ]; then
      fver_json="$(tr -d '\n' < "$CURRENT_LINK/frontend/dist/version.json" 2>/dev/null || true)"
      if printf '%s' "$fver_json" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"$STATE_VERSION\""; then
        _doc_ok "前端 version.json 版本一致: $fver_json"
      else
        _doc_fail "前端 version.json 版本不一致: $fver_json"
      fi
    else
      _doc_warn "缺少 frontend/dist/version.json（重新打包/升级后生成）"
    fi
    if grep -q 'name="ndr-version"' "$CURRENT_LINK/frontend/dist/index.html" 2>/dev/null; then
      _doc_ok "index.html 已注入 ndr-version/ndr-build meta 标签"
    else
      _doc_warn "index.html 未注入 ndr-version meta 标签"
    fi
  else
    _doc_fail "缺少预构建前端: $CURRENT_LINK/frontend/dist/index.html"
  fi

  if [ "$MODE" = "native" ]; then
    if [ -x "$CURRENT_LINK/.venv/bin/python" ]; then
      if ( cd "$CURRENT_LINK/backend" && NDR_DATA_DIR="$DATA_DIR" "$CURRENT_LINK/.venv/bin/python" -c 'import fastapi, uvicorn, sqlalchemy, pydantic, pydantic_settings, jwt, httpx, psutil; print("deps-ok")' ) >/dev/null 2>&1; then
        _doc_ok "Python 虚拟环境存在且核心依赖可导入: $CURRENT_LINK/.venv"
      else
        _doc_fail "虚拟环境依赖缺失或无法导入: $CURRENT_LINK/.venv（可重新执行 upgrade 修复）"
      fi
    else
      _doc_fail "缺少虚拟环境解释器: $CURRENT_LINK/.venv/bin/python"
    fi
    if [ -f "$UNIT_PATH" ]; then
      _doc_ok "systemd 单元存在: $UNIT_PATH"
    else
      _doc_fail "systemd 单元缺失: $UNIT_PATH（可重新执行 upgrade 修复）"
    fi
    local sstate=""
    sstate="$(service_state_native)"
    if [ "$sstate" = "active" ]; then
      _doc_ok "systemd 服务状态: active（$NDR_UNIT）"
    else
      _doc_fail "systemd 服务未运行: $sstate（$NDR_UNIT）；查看 journalctl -u $NDR_UNIT -n 100"
    fi
  else
    if command -v docker >/dev/null 2>&1; then
      local cstate=""
      cstate="$(docker_state)"
      if [ "$cstate" = "running" ]; then
        _doc_ok "容器 sulan-ndr-center: running"
      else
        _doc_fail "容器 sulan-ndr-center 状态: $cstate"
      fi
    else
      _doc_fail "未找到 docker 命令（Docker 模式）"
    fi
  fi

  if [ -s "$CERTS_DIR/server.crt" ] && [ -s "$CERTS_DIR/server.key" ]; then
    _doc_ok "TLS 证书存在: $CERTS_DIR/server.crt 与 server.key"
    local keyperm=""
    keyperm="$(stat -c '%a' "$CERTS_DIR/server.key" 2>/dev/null || true)"
    if [ "$keyperm" = "600" ] || [ "$keyperm" = "400" ]; then
      _doc_ok "TLS 私钥权限: $keyperm"
    else
      _doc_warn "TLS 私钥权限为 ${keyperm:-未知}（建议 600）"
    fi
    if command -v openssl >/dev/null 2>&1; then
      if run_logged openssl x509 -in "$CERTS_DIR/server.crt" -noout -checkend 0; then
        if run_logged openssl x509 -in "$CERTS_DIR/server.crt" -noout -checkend 2592000; then
          _doc_ok "TLS 证书有效（30 天内不过期）"
        else
          _doc_warn "TLS 证书将在 30 天内过期，请尽快更换"
        fi
      else
        _doc_fail "TLS 证书已过期或无法解析"
      fi
    else
      _doc_warn "未找到 openssl，跳过证书有效期检查"
    fi
  else
    _doc_fail "TLS 证书缺失: $CERTS_DIR/server.crt 或 server.key"
  fi

  local secret="$DATA_DIR/.secret"
  if [ -s "$secret" ]; then
    local sper=""
    sper="$(stat -c '%a' "$secret" 2>/dev/null || true)"
    if [ "$sper" = "600" ] || [ "$sper" = "400" ]; then
      _doc_ok "数据目录密钥存在且权限为 $sper: $secret"
    else
      _doc_warn "数据目录密钥权限为 ${sper:-未知}（建议 600）: $secret"
    fi
  else
    _doc_fail "缺少数据目录密钥: $secret"
  fi
  if [ -d "$DATA_DIR" ] && [ -w "$DATA_DIR" ]; then
    _doc_ok "数据目录存在且可写: $DATA_DIR"
  else
    _doc_fail "数据目录不存在或不可写: $DATA_DIR"
  fi
  local db_file="$DATA_DIR/ndr.db"
  if [ -f "$db_file" ]; then
    _doc_ok "SQLite 数据库存在: $db_file"
  else
    _doc_warn "未找到 SQLite 数据库: $db_file（服务首次启动/迁移时创建；或使用外部数据库）"
  fi

  # E-04：ndr.env 仍保留初始口令且 admin 已完成首次改密时只读告警（不失败、不读取/回显口令值）
  local env_initial_pw_set=""
  if [ -f "$ENV_FILE" ]; then env_initial_pw_set="$(ndr_env_get "$ENV_FILE" NDR_INITIAL_ADMIN_PASSWORD || true)"; fi
  if [ -n "$env_initial_pw_set" ]; then
    local admin_mcp=""
    if [ -f "$db_file" ] && command -v python3 >/dev/null 2>&1; then
      admin_mcp="$(python3 - "$db_file" <<'PY' 2>/dev/null || true
import sqlite3, sys
try:
    con = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True)
    row = con.execute("select must_change_password from users where username = 'admin'").fetchone()
    con.close()
    if row is not None:
        print('1' if row[0] else '0')
except Exception:
    pass
PY
)"
    fi
    if [ "$admin_mcp" = "0" ]; then
      _doc_warn "E-04: ndr.env 仍包含已失效的 NDR_INITIAL_ADMIN_PASSWORD，但 admin 已完成首次改密（must_change_password=0）；建议从 $ENV_FILE 删除该变量（只读告警，不影响运行）"
    elif [ "$admin_mcp" = "1" ]; then
      _doc_ok "初始管理员待首次改密（must_change_password=1）；完成首次改密后建议从 ndr.env 删除 NDR_INITIAL_ADMIN_PASSWORD"
    fi
  fi

  local avail_kb="" avail_mb=0
  avail_kb="$(df -Pk "$DATA_DIR" 2>/dev/null | awk 'NR==2 {print $4}' || true)"
  case "${avail_kb:-}" in
    ''|*[!0-9]*) _doc_warn "无法读取数据目录所在磁盘剩余空间" ;;
    *)
      avail_mb=$((avail_kb / 1024))
      if [ "$avail_mb" -lt 1024 ]; then
        _doc_warn "数据目录所在磁盘剩余空间不足 1GB（约 ${avail_mb}MB）"
      else
        _doc_ok "数据目录所在磁盘剩余空间约 ${avail_mb}MB"
      fi
      ;;
  esac

  if ndr_health_check "$HTTPS_PORT" "$STATE_VERSION"; then
    _doc_ok "HTTPS 健康检查通过（https://127.0.0.1:$HTTPS_PORT/api/v1/health）"
  else
    _doc_fail "HTTPS 健康检查失败（https://127.0.0.1:$HTTPS_PORT/api/v1/health）"
  fi
  if ndr_check_version "$HTTPS_PORT" "$STATE_VERSION"; then
    _doc_ok "/api/v1/version 版本与安装清单一致（$STATE_VERSION）"
  else
    _doc_fail "/api/v1/version 版本不一致或不可访问"
  fi

  if [ -d "$CURRENT_LINK/deploy/wheelhouse/$ARCH" ]; then
    local wcount=""
    wcount="$(ls -1 "$CURRENT_LINK/deploy/wheelhouse/$ARCH"/*.whl 2>/dev/null | wc -l | tr -d ' ')"
    _doc_ok "离线 wheelhouse 存在: $ARCH（${wcount} 个 wheel）"
  else
    _doc_warn "当前发布未包含离线 wheelhouse/$ARCH（在线安装或精简打包时正常）"
  fi

  _ndr_emit "== doctor 结果: PASS=$pass WARN=$warn FAIL=$fail =="
  if [ "$fail" -gt 0 ]; then
    exit 1
  fi
  return 0
}

# =====================================================================
# 入口
# =====================================================================
case "$COMMAND" in
  help) usage; exit 0 ;;
  install) cmd_install ;;
  upgrade) cmd_upgrade ;;
  uninstall) cmd_uninstall ;;
  status) cmd_status ;;
  restart) cmd_restart ;;
  backup) cmd_backup ;;
  restore) cmd_restore ;;
  doctor) cmd_doctor ;;
  *) die "未知子命令: $COMMAND（使用 --help 查看用法）" 2 ;;
esac
