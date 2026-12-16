#!/usr/bin/env bash
# Sulan NDR Probe one-click installer (packaged with every probe release).
#
# Actions: install (default) | status | uninstall | help
# Typical install / upgrade:
#   sudo ./install-probe.sh --center https://CENTER:9443 --token-file /root/probe-token.txt \
#        --name probe-edge-01 --interface eth1
# See README.md (packaged) or deploy/probe/README.md in the source tree.
set -Eeuo pipefail
export PYTHONDONTWRITEBYTECODE=1
umask 022

PRODUCT="Sulan NDR Probe"
SERVICE_NAME="sulan-probe"
DEFAULT_PREFIX="/opt/sulan-probe"
DEFAULT_DATA_DIR="/var/lib/sulan-probe"
DEFAULT_USER="sulan-probe"

ACTION="install"
CENTER=""
TOKEN_FILE=""
PROBE_NAME=""
GROUP_NAME=""
IFACE=""
HOSTNAME_OPT=""
PREFIX="$DEFAULT_PREFIX"
DATA_DIR="$DEFAULT_DATA_DIR"
PROBE_USER="$DEFAULT_USER"
CA_CERT=""
INSECURE=0
NO_START=0
DRY_RUN=0
PURGE=0
SYSROOT=""
ROOT=""
ROOT_SET=0
PKG_ROOT=""
BUNDLE_PATH=""
TMP_BUNDLE_DIR=""
ARCH=""
PYTHON_BIN="python3"
PY_VER=""
PYTHON_DONE=0

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

TRANSACTION_ACTIVE=0
ROLLBACK_DONE=0
TMP_TOKEN=""
BACKUP_DIR=""
STAGE_PARENT=""
NEW_VENV=""
PREFIX_CREATED=0
DATA_CREATED=0
WAS_ACTIVE=0
NEW_APP_INSTALLED=0
OLD_APP_MOVED=0
NEW_ENV_INSTALLED=0
NEW_CA_INSTALLED=0
NEW_UNIT_INSTALLED=0
USER_CREATED=0

log() { printf "[install-probe] %s\n" "$*"; }
warn() { printf "[install-probe] WARN: %s\n" "$*" >&2; }
ok() { printf "[install-probe] OK: %s\n" "$*"; }

usage() {
  cat <<'EOF'
Sulan NDR Probe 一键安装器

用法:
  install-probe.sh [install|status|uninstall] [options]
  install-probe.sh --help

install（默认）首次安装或重复执行升级:
  --bundle PATH         探针发布包：.zip 或已解压目录（默认使用脚本所在目录；.zip 解压需要 python3 zipfile 或 unzip）
  --center URL          中心地址，必须 https://主机[:端口]（例如 https://192.168.1.10:9443）
  --token-file FILE     中心创建的注册令牌文件（首次安装必须；升级复用节点时可选）
  --name NAME           节点名称（首次安装必须；升级保留原节点身份）
  --group GROUP         节点分组（可选，仅首次注册生效）
  --interface NIC       采集网卡（可选；写入 probe.env，优先级高于中心下发配置）
  --hostname HOST       上报主机名（可选，仅首次注册）
  --prefix DIR          安装目录（默认 /opt/sulan-probe）
  --data-dir DIR        数据目录，含 node.json/队列（默认 /var/lib/sulan-probe）
  --user USER           运行服务的系统用户（默认 sulan-probe）
  --ca-cert FILE        信任中心自签证书（PEM；保留系统默认根证书）
  --insecure            禁用中心 TLS 证书校验（仅显式指定时生效，不推荐生产使用）
  --no-start            仅安装并 enable，不立即启动服务
  --dry-run             只校验参数与环境并打印计划，不写入任何文件
  --sysroot DIR         测试/离线根目录（把 /opt、/var、/etc 映射到 DIR 下，配合 mockbin 使用）

uninstall:
  --prefix/--data-dir/--user 同上；--purge 同时删除数据目录（默认保留数据）
  --dry-run 仅打印卸载计划

status:
  打印安装目录、服务状态、节点 ID/名称/中心地址与采集/TLS 配置（不显示节点密钥）

说明:
  - 注册令牌只从 --token-file 或环境变量 PROBE_ENROLL_TOKEN 读取，不接受 --token 明文参数；
    令牌不会写入 probe.env、日志或 systemd 单元。
  - 探针主动出站访问中心 HTTPS 9443；探针主机不需要开放入站端口。
  - 采集使用 CAP_NET_RAW 进行旁路抓包；未指定 --interface 或回退时使用演示流量并在日志告警。
EOF
}

normalize_slashes() {
  local p="$1"
  while [ "${#p}" -gt 1 ] && [ "${p%/}" != "$p" ]; do p="${p%/}"; done
  printf '%s' "$p"
}

validate_abs_path() {
  local val label="$2"
  val="$(normalize_slashes "$1")"
  [ -n "$val" ] || die "$label 不能为空" 2
  if [ "$val" = "/" ]; then die "$label 不能为 /" 2; fi
  if ! printf '%s' "$val" | grep -Eq '^/[A-Za-z0-9._/-]+$'; then
    die "$label 必须是仅含字母数字 . _ - / 的绝对路径: $1" 2
  fi
  case "$val" in
    *"/../"*|*"/.."|*"/./"*|*"/."|*"//"*) die "$label 含非法路径段: $1" 2 ;;
  esac
  printf '%s' "$val"
}

die() {
  local msg="$1" code="${2:-1}"
  printf "[install-probe] ERROR: %s\n" "$msg" >&2
  if [ "${TRANSACTION_ACTIVE:-0}" = "1" ]; then
    trap - ERR
    set +e
    perform_rollback
  fi
  exit "$code"
}

need_val() {
  [ -n "${2:-}" ] || die "参数 $1 需要一个值" 2
}

cleanup() {
  set +e
  if [ -n "${TMP_TOKEN:-}" ] && [ -f "$TMP_TOKEN" ]; then rm -f "$TMP_TOKEN"; fi
  if [ -n "${TMP_BUNDLE_DIR:-}" ] && [ -d "$TMP_BUNDLE_DIR" ]; then rm -rf "$TMP_BUNDLE_DIR"; fi
}
trap cleanup EXIT

on_error() {
  local rc=$?
  trap - ERR
  set +e
  if [ "${TRANSACTION_ACTIVE:-0}" = "1" ]; then perform_rollback; fi
  exit "$rc"
}
trap on_error ERR

env_get() {
  local file="$1" key="$2"
  [ -f "$file" ] || return 0
  awk -F= -v k="$key" '$1==k { sub(/^[^=]*=/, ""); print; exit }' "$file" 2>/dev/null || true
}

node_field() {
  local file="$1" key="$2"
  [ -f "$file" ] || { printf ''; return 0; }
  "$PYTHON_BIN" - "$file" "$key" <<'PY' 2>/dev/null || true
import json, sys
try:
    with open(sys.argv[1], "r", encoding="utf-8") as fh:
        data = json.load(fh)
    val = data.get(sys.argv[2], "") if isinstance(data, dict) else ""
    if val is None:
        val = ""
    print(val if isinstance(val, (str, int, float)) else "")
except Exception:
    print("")
PY
}

check_python() {
  if [ "$PYTHON_DONE" = "1" ]; then return 0; fi
  PYTHON_BIN="${PYTHON3:-python3}"
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || die "未找到 python3，请先安装 openEuler 24.03 自带的 Python 3.11（python3 / python3-pip）" 2
  PY_VER="$("$PYTHON_BIN" -c 'import sys; print("%d.%d" % (sys.version_info[0], sys.version_info[1]))' 2>/dev/null || true)"
  [ -n "$PY_VER" ] || die "无法执行 python3 版本检测" 2
  if [ "$PY_VER" != "3.11" ]; then
    die "探针离线 wheelhouse 面向 Python 3.11（openEuler 24.03 默认版本），当前 python3 为 $PY_VER；请安装 python3.11 后重试" 2
  fi
  PYTHON_DONE=1
}

extract_probe_zip() {
  local zsrc="$1" dest="$2" py
  py="${PYTHON3:-python3}"
  if command -v "$py" >/dev/null 2>&1 && "$py" -c 'import zipfile' >/dev/null 2>&1; then
    "$py" - "$zsrc" "$dest" <<'PY'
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
  die "解压探针 ZIP 需要 python3（zipfile）或 unzip，请先安装其一" 2
}

resolve_bundle() {
  [ -n "$BUNDLE_PATH" ] || return 0
  [ "$ACTION" = "install" ] || die "--bundle 仅支持 install 操作" 2
  local src="$BUNDLE_PATH"
  case "$src" in
    *.zip|*.ZIP)
      check_python
      TMP_BUNDLE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sulan-probe-bundle.XXXXXX")" || die "无法创建临时解压目录" 2
      extract_probe_zip "$src" "$TMP_BUNDLE_DIR" || die "解压探针 ZIP 失败（文件损坏或路径不安全）: $src" 2
      local found="" d
      if [ -f "$TMP_BUNDLE_DIR/install-probe.sh" ] && [ -d "$TMP_BUNDLE_DIR/backend/probe" ]; then
        found="$TMP_BUNDLE_DIR"
      else
        for d in "$TMP_BUNDLE_DIR"/*; do
          if [ -d "$d" ] && [ -f "$d/install-probe.sh" ] && [ -d "$d/backend/probe" ]; then found="$d"; break; fi
        done
      fi
      [ -n "$found" ] || die "ZIP 中未找到探针发布包目录（需要 install-probe.sh 与 backend/probe）: $src" 2
      PKG_ROOT="$found"
      ;;
    *)
      [ -d "$src" ] || die "--bundle 需要探针 ZIP 文件或已解压目录: $BUNDLE_PATH" 2
      PKG_ROOT="$(CDPATH= cd -- "$src" && pwd)"
      ;;
  esac
}

detect_arch() {
  local m
  m="$(uname -m 2>/dev/null || echo unknown)"
  case "$m" in
    x86_64|amd64) ARCH="x86_64" ;;
    aarch64|arm64) ARCH="aarch64" ;;
    *) die "不支持的 CPU 架构: $m（仅支持 x86_64 / aarch64）" 2 ;;
  esac
}

validate_common() {
  PREFIX="$(validate_abs_path "$PREFIX" "--prefix")" || exit 2
  DATA_DIR="$(validate_abs_path "$DATA_DIR" "--data-dir")" || exit 2
  case "$DATA_DIR/" in
    "$PREFIX/"*) die "--data-dir 不能位于 --prefix 目录内（卸载语义会冲突）: $DATA_DIR" 2 ;;
  esac
  if ! printf '%s' "$PROBE_USER" | grep -Eq '^[a-z_][a-z0-9_-]{0,30}$'; then
    die "无效的 --user（仅允许小写字母数字 _ -，以字母/_ 开头）: $PROBE_USER" 2
  fi
  if [ "$PROBE_USER" = "root" ]; then die "--user 不能为 root" 2; fi
  if [ -n "$SYSROOT" ]; then
    [ -d "$SYSROOT" ] || die "--sysroot 目录不存在: $SYSROOT" 2
    ROOT="$(cd "$SYSROOT" && pwd -P)"
    ROOT="${ROOT%/}"
    if ! printf '%s' "$ROOT" | grep -Eq '^/[A-Za-z0-9._/-]*$'; then
      die "--sysroot 路径含不支持的字符（测试用路径请仅用字母数字 . _ - /）: $SYSROOT" 2
    fi
  fi
  phys_prefix="${ROOT}${PREFIX}"
  phys_data="${ROOT}${DATA_DIR}"
  unit_dir="${ROOT}/etc/systemd/system"
  unit_file="${unit_dir}/${SERVICE_NAME}.service"
  [ "$phys_prefix" != "/" ] || die "安装目录不能为根目录" 2
  [ "$phys_data" != "/" ] || die "数据目录不能为根目录" 2
}

require_root() {
  if [ -z "$ROOT" ] && [ "$DRY_RUN" != "1" ]; then
    local uid
    uid="$(id -u 2>/dev/null || echo 1)"
    [ "$uid" = "0" ] || die "此操作需要 root 权限，请使用 sudo 运行" 1
  fi
}

normalize_center() {
  local u="$1" rest port
  [ -n "$u" ] || die "--center 不能为空（例如 https://192.168.1.10:9443）" 2
  while [ "${u%/}" != "$u" ]; do u="${u%/}"; done
  case "$u" in
    https://*) ;;
    *) die "--center 必须为 https:// 地址（例如 https://192.168.1.10:9443）" 2 ;;
  esac
  rest="${u#https://}"
  if printf '%s' "$rest" | grep -Eq '[:@?#[:space:]]'; then
    if ! printf '%s' "$rest" | grep -Eq '^([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?):[0-9]{1,5}$' && ! printf '%s' "$rest" | grep -Eq '^\[[0-9A-Fa-f:]+\]:[0-9]{1,5}$'; then
      die "--center 格式无效（仅支持 https://主机[:端口]，不要包含路径、凭据或查询参数）: $u" 2
    fi
    port="${rest##*:}"
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ]; then die "--center 端口无效: $port" 2; fi
  else
    if ! printf '%s' "$rest" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$'; then
      die "--center 主机名无效: $u" 2
    fi
  fi
  printf '%s' "$u"
}

normalize_center_api() {
  local u="$1"
  while [ "${u%/}" != "$u" ]; do u="${u%/}"; done
  case "$u" in
    */api/v1) printf '%s' "$u" ;;
    *) printf '%s/api/v1' "$u" ;;
  esac
}

validate_name() {
  local v="$1" label="$2"
  if ! printf '%s' "$v" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._:@-]{0,63}$'; then
    die "$label 仅允许字母数字及 . _ : @ -，长度 1-64: $v" 2
  fi
}

validate_optional() {
  if [ -n "$PROBE_NAME" ]; then validate_name "$PROBE_NAME" "--name"; fi
  if [ -n "$GROUP_NAME" ]; then validate_name "$GROUP_NAME" "--group"; fi
  if [ -n "$IFACE" ]; then
    if ! printf '%s' "$IFACE" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$'; then
      die "--interface 网卡名无效: $IFACE" 2
    fi
  fi
  if [ -n "$HOSTNAME_OPT" ]; then
    if ! printf '%s' "$HOSTNAME_OPT" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'; then
      die "--hostname 主机名无效: $HOSTNAME_OPT" 2
    fi
  fi
  if [ "$INSECURE" = "1" ] && [ -n "$CA_CERT" ]; then
    die "--ca-cert 与 --insecure 不能同时使用" 2
  fi
  if [ -n "$CA_CERT" ]; then
    [ -f "$CA_CERT" ] && [ -r "$CA_CERT" ] || die "--ca-cert 文件不存在或不可读: $CA_CERT" 2
    if [ "$(wc -c < "$CA_CERT" | tr -d ' ')" -gt 1048576 ]; then die "--ca-cert 文件过大（超过 1MB）" 2; fi
  fi
  if [ -n "$TOKEN_FILE" ]; then
    [ -f "$TOKEN_FILE" ] && [ -r "$TOKEN_FILE" ] || die "--token-file 文件不存在或不可读: $TOKEN_FILE" 2
    if [ "$(wc -c < "$TOKEN_FILE" | tr -d ' ')" -gt 4096 ]; then die "--token-file 文件过大（令牌文件应小于 4KB）" 2; fi
  fi
}

# ---------------------------------------------------------------------------
# status
# ---------------------------------------------------------------------------
run_status() {
  check_python
  local installed="no" service_state="unknown" release="-" node_id="" node_name="" center="" group="" tls="verify" cap_mode="-" cap_iface="-" envfile="$phys_prefix/probe.env"
  if [ -f "$phys_prefix/app/backend/probe/__main__.py" ] || [ -f "$phys_prefix/probe.env" ] || [ -f "$phys_prefix/install-probe.sh" ]; then installed="yes"; fi
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then service_state="active"; else service_state="inactive"; fi
  fi
  if [ -f "$phys_prefix/app/VERSION" ]; then release="$(tr -d ' \r\n' < "$phys_prefix/app/VERSION" 2>/dev/null || echo '-')"; fi
  if [ -f "$phys_data/node.json" ]; then
    node_id="$(node_field "$phys_data/node.json" node_id)"
    node_name="$(node_field "$phys_data/node.json" name)"
    center="$(node_field "$phys_data/node.json" center_url)"
    group="$(node_field "$phys_data/node.json" group_name)"
  fi
  if [ -f "$envfile" ]; then
    local env_iface env_ins env_ca
    env_iface="$(env_get "$envfile" PROBE_CAPTURE_INTERFACE || true)"
    env_ins="$(env_get "$envfile" PROBE_TLS_INSECURE || true)"
    env_ca="$(env_get "$envfile" PROBE_CA_CERT || true)"
    cap_mode="$(env_get "$envfile" PROBE_CAPTURE_MODE || true)"; [ -n "$cap_mode" ] || cap_mode="live"
    cap_iface="${env_iface:--}"
    case "$env_ins" in 1|true|TRUE|yes|YES|on|ON) tls="insecure" ;; *) if [ -n "$env_ca" ]; then tls="ca"; else tls="verify"; fi ;; esac
  fi
  printf "product: %s\n" "$PRODUCT"
  printf "installed: %s\n" "$installed"
  printf "prefix: %s\n" "$phys_prefix"
  printf "data_dir: %s\n" "$phys_data"
  printf "service: %s\n" "$service_state"
  printf "release: %s\n" "$release"
  printf "node_id: %s\n" "${node_id:--}"
  printf "node_name: %s\n" "${node_name:--}"
  printf "center: %s\n" "${center:--}"
  printf "group: %s\n" "${group:--}"
  printf "capture_mode: %s\n" "${cap_mode:--}"
  printf "capture_interface: %s\n" "${cap_iface:--}"
  printf "tls: %s\n" "$tls"
  if [ "$installed" = "yes" ]; then return 0; else return 1; fi
}

# ---------------------------------------------------------------------------
# uninstall
# ---------------------------------------------------------------------------
run_uninstall() {
  require_root
  if [ -d "$phys_prefix" ]; then
    if [ ! -f "$phys_prefix/probe.env" ] && [ ! -f "$phys_prefix/install-probe.sh" ] && [ ! -d "$phys_prefix/app" ]; then
      die "拒绝删除非探针安装目录: $phys_prefix（未发现 probe.env/app/install-probe.sh）" 2
    fi
  fi
  if [ "$DRY_RUN" = "1" ]; then
    log "dry-run 卸载计划:"
    log "  - 停止并禁用服务 $SERVICE_NAME，删除 systemd 单元 $unit_file"
    log "  - 删除安装目录 $phys_prefix"
    log "  - 删除系统用户 ${PROBE_USER}（若存在）"
    if [ "$PURGE" = "1" ]; then log "  - 删除数据目录 $phys_data（--purge）"; else log "  - 保留数据目录 $phys_data（默认；--purge 才删除）"; fi
    ok "dry-run 完成（未修改任何文件）"
    return 0
  fi
  log "卸载 $PRODUCT ..."
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || warn "停止服务失败，继续卸载"; fi
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
  fi
  local unit_removed=0
  if [ -f "$unit_file" ]; then rm -f "$unit_file"; unit_removed=1; fi
  if [ "$unit_removed" = "1" ] && command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1 || true; fi
  if [ -d "$phys_prefix" ]; then
    rm -rf "$phys_prefix"
    ok "已删除安装目录: $phys_prefix"
  else
    log "安装目录不存在，跳过: $phys_prefix"
  fi
  if id -u "$PROBE_USER" >/dev/null 2>&1; then
    if userdel "$PROBE_USER" >/dev/null 2>&1; then ok "已删除系统用户: $PROBE_USER"; else warn "删除用户 $PROBE_USER 失败（可能仍有进程占用），请手动处理"; fi
  else
    log "系统用户不存在，跳过: $PROBE_USER"
  fi
  if [ "$PURGE" = "1" ]; then
    if [ -d "$phys_data" ]; then rm -rf "$phys_data"; ok "已删除数据目录: $phys_data"; else log "数据目录不存在，跳过: $phys_data"; fi
  else
    if [ -d "$phys_data" ]; then
      log "已保留数据目录（含节点身份/离线队列）: $phys_data"
      log "  重新安装同中心时可复用节点；彻底清除请追加 --purge 或手动删除"
    fi
  fi
  ok "卸载完成"
}

# ---------------------------------------------------------------------------
# install helpers
# ---------------------------------------------------------------------------
collect_old_env() {
  OLD_CAPTURE_MODE=""; OLD_CAPTURE_INTERFACE=""; OLD_PCAP=""; OLD_TLS_INSECURE=""; OLD_CA_CERT=""
  local envfile="$phys_prefix/probe.env"
  [ -f "$envfile" ] || return 0
  OLD_CAPTURE_MODE="$(env_get "$envfile" PROBE_CAPTURE_MODE || true)"
  OLD_CAPTURE_INTERFACE="$(env_get "$envfile" PROBE_CAPTURE_INTERFACE || true)"
  OLD_PCAP="$(env_get "$envfile" PROBE_PCAP || true)"
  OLD_TLS_INSECURE="$(env_get "$envfile" PROBE_TLS_INSECURE || true)"
  OLD_CA_CERT="$(env_get "$envfile" PROBE_CA_CERT || true)"
}

install_validate() {
  [ -n "$CENTER" ] || die "缺少 --center 参数（例如 --center https://192.168.1.10:9443）" 2
  CENTER="$(normalize_center "$CENTER")" || exit 2
  detect_arch
  validate_optional
  check_python
  if [ -z "$PKG_ROOT" ]; then PKG_ROOT="$SCRIPT_DIR"; fi
  if [ ! -d "$PKG_ROOT/backend/probe" ] || [ ! -d "$PKG_ROOT/backend/app" ] || [ ! -f "$PKG_ROOT/deploy/probe/probe_entry.py" ] || [ ! -d "$PKG_ROOT/wheelhouse/$ARCH" ]; then
    die "当前脚本不是完整的探针发布包（或架构不匹配）：请在解包后的 sulan-probe-<version>-linux-<arch> 目录内运行 install-probe.sh" 2
  fi
  for f in deploy/probe/run_probe.sh deploy/probe/sulan-probe.service.in deploy/probe/probe_entry.py backend/requirements.txt backend/requirements.lock; do
    [ -f "$PKG_ROOT/$f" ] || die "探针发布包缺少文件: $f" 2
  done
  if ! ls "$PKG_ROOT/wheelhouse/$ARCH"/*.whl >/dev/null 2>&1; then
    die "探针发布包缺少 $ARCH 离线 wheel: $PKG_ROOT/wheelhouse/$ARCH" 2
  fi
  local node_file="$phys_data/node.json"
  NODE_EXISTS=0; REUSE_NODE=0; NODE_CENTER=""; NODE_NAME=""
  if [ -f "$node_file" ]; then
    NODE_EXISTS=1
    NODE_CENTER="$(node_field "$node_file" center_url || true)"
    NODE_NAME="$(node_field "$node_file" name || true)"
    local expected actual
    expected="$(normalize_center_api "$CENTER")"
    actual="$(normalize_center_api "$NODE_CENTER")"
    if [ "$actual" != "$expected" ]; then
      die "数据目录 $phys_data 已注册到其他中心（$NODE_CENTER），拒绝覆盖；请改用其他 --data-dir，或卸载并加 --purge 后重新安装" 2
    fi
    REUSE_NODE=1
    ENROLL_NAME="${PROBE_NAME:-$NODE_NAME}"
    [ -n "$ENROLL_NAME" ] || die "已有 node.json 缺少节点名称，请提供 --name" 2
    if [ -n "$PROBE_NAME" ] && [ "$PROBE_NAME" != "$NODE_NAME" ]; then
      warn "已有节点名称为 $NODE_NAME，升级将保留原节点身份（--name $PROBE_NAME 仅用于首次注册）"
    fi
  else
    REUSE_NODE=0
    [ -n "$PROBE_NAME" ] || die "首次安装必须提供 --name（节点名称）" 2
    ENROLL_NAME="$PROBE_NAME"
    if [ -z "$TOKEN_FILE" ] && [ -z "${PROBE_ENROLL_TOKEN:-}" ]; then
      die "首次安装需要注册令牌：请通过 --token-file FILE 或环境变量 PROBE_ENROLL_TOKEN 提供" 2
    fi
  fi
}

resolve_effective_config() {
  collect_old_env
  CAPTURE_MODE="$OLD_CAPTURE_MODE"
  case "$CAPTURE_MODE" in live|demo|off|"") ;; *) warn "忽略无法识别的旧 PROBE_CAPTURE_MODE 值: $CAPTURE_MODE"; CAPTURE_MODE="" ;; esac
  [ -n "$CAPTURE_MODE" ] || CAPTURE_MODE="live"
  CAPTURE_INTERFACE="$OLD_CAPTURE_INTERFACE"
  if [ -n "$IFACE" ]; then CAPTURE_INTERFACE="$IFACE"; fi
  if [ -n "$CAPTURE_INTERFACE" ] && ! printf '%s' "$CAPTURE_INTERFACE" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9_.:-]{0,31}$'; then
    warn "忽略无法识别的旧 PROBE_CAPTURE_INTERFACE 值: $CAPTURE_INTERFACE"
    CAPTURE_INTERFACE=""
  fi
  PCAP_PATH="$OLD_PCAP"
  if [ -n "$PCAP_PATH" ] && ! printf '%s' "$PCAP_PATH" | grep -Eq '^/[A-Za-z0-9._/-]+$'; then
    warn "忽略无法识别的旧 PROBE_PCAP 值: $PCAP_PATH"
    PCAP_PATH=""
  fi
  TLS_MODE="verify"
  CA_ENV_PATH=""
  case "$OLD_TLS_INSECURE" in 1|true|TRUE|yes|YES|on|ON) OLD_TLS_INSECURE_NORM="1" ;; *) OLD_TLS_INSECURE_NORM="" ;; esac
  if [ "$INSECURE" = "1" ]; then
    TLS_MODE="insecure"
  elif [ -n "$CA_CERT" ]; then
    TLS_MODE="ca"
    CA_ENV_PATH="$phys_prefix/ca/center-ca.pem"
  elif [ -n "$OLD_TLS_INSECURE_NORM" ]; then
    TLS_MODE="insecure"
  elif [ -n "$OLD_CA_CERT" ] && [ -f "$OLD_CA_CERT" ]; then
    TLS_MODE="ca"
    CA_ENV_PATH="$OLD_CA_CERT"
  fi
}

print_plan() {
  log "dry-run（仅校验，不写入任何文件）"
  log "  操作: install/upgrade"
  log "  架构: $ARCH；Python: $PY_VER；用户: $PROBE_USER"
  log "  安装目录: $phys_prefix；数据目录: $phys_data"
  log "  中心: $CENTER；节点名: $ENROLL_NAME；模式: $([ "$REUSE_NODE" = "1" ] && echo 复用已有节点 || echo 首次注册)"
  if [ -n "$CAPTURE_INTERFACE" ]; then log "  采集网卡: $CAPTURE_INTERFACE（模式 $CAPTURE_MODE）"; else log "  采集网卡: 未指定（将使用中心配置；未配置时告警并回退演示流量）"; fi
  log "  TLS: $TLS_MODE"
  if [ "$NO_START" = "1" ]; then log "  服务: 仅 enable，不立即启动（--no-start）"; else log "  服务: enable 并启动 $SERVICE_NAME"; fi
}

perform_rollback() {
  if [ "${ROLLBACK_DONE:-0}" = "1" ]; then return 0; fi
  ROLLBACK_DONE=1
  TRANSACTION_ACTIVE=0
  set +e
  warn "安装失败，开始回滚..."
  if command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then systemctl stop "$SERVICE_NAME" >/dev/null 2>&1; fi
  fi
  if [ "${NEW_APP_INSTALLED:-0}" = "1" ]; then rm -rf "$phys_prefix/app"; fi
  if [ "${OLD_APP_MOVED:-0}" = "1" ] && [ -d "$BACKUP_DIR/app" ]; then mv "$BACKUP_DIR/app" "$phys_prefix/app"; fi
  if [ "${NEW_ENV_INSTALLED:-0}" = "1" ]; then
    if [ -f "$BACKUP_DIR/probe.env" ]; then cp -p "$BACKUP_DIR/probe.env" "$phys_prefix/probe.env"; chmod 600 "$phys_prefix/probe.env"; else rm -f "$phys_prefix/probe.env"; fi
  fi
  if [ -d "$BACKUP_DIR/ca" ]; then
    rm -rf "$phys_prefix/ca"; cp -R "$BACKUP_DIR/ca" "$phys_prefix/ca"
  elif [ "${NEW_CA_INSTALLED:-0}" = "1" ]; then
    rm -rf "$phys_prefix/ca"
  fi
  if [ "${DATA_CREATED:-0}" = "1" ]; then
    rm -rf "$phys_data"
  elif [ -d "$BACKUP_DIR/data" ]; then
    mkdir -p "$phys_data"
    for nf in node.json config.json queue.db queue.db-wal queue.db-shm; do
      if [ -f "$BACKUP_DIR/data/$nf" ]; then cp -p "$BACKUP_DIR/data/$nf" "$phys_data/$nf"; else
        case "$nf" in queue.db|queue.db-wal|queue.db-shm) ;; *) rm -f "$phys_data/$nf" ;; esac
      fi
    done
  fi
  if [ -n "${NEW_VENV:-}" ] && [ -d "$NEW_VENV" ]; then rm -rf "$NEW_VENV"; fi
  if [ -n "${STAGE_PARENT:-}" ] && [ -d "$STAGE_PARENT" ]; then rm -rf "$STAGE_PARENT"; fi
  if [ -f "$BACKUP_DIR/sulan-probe.service" ]; then
    mkdir -p "$unit_dir"; cp "$BACKUP_DIR/sulan-probe.service" "$unit_file"; chmod 644 "$unit_file"
  else
    rm -f "$unit_file"
    if [ "${NEW_UNIT_INSTALLED:-0}" = "1" ] && command -v systemctl >/dev/null 2>&1; then systemctl disable "$SERVICE_NAME" >/dev/null 2>&1; fi
  fi
  if [ -f "$BACKUP_DIR/install-probe.sh" ]; then
    cp "$BACKUP_DIR/install-probe.sh" "$phys_prefix/install-probe.sh"; chmod 755 "$phys_prefix/install-probe.sh"
  elif [ "${PREFIX_CREATED:-0}" = "0" ] && [ -f "$phys_prefix/install-probe.sh" ] && [ "${OLD_APP_MOVED:-0}" = "1" ]; then
    rm -f "$phys_prefix/install-probe.sh"
  fi
  if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload >/dev/null 2>&1; fi
  if [ "${WAS_ACTIVE:-0}" = "1" ] && [ -d "$phys_prefix/app" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl start "$SERVICE_NAME" >/dev/null 2>&1
  fi
  if [ "${USER_CREATED:-0}" = "1" ] && command -v userdel >/dev/null 2>&1; then
    userdel "$PROBE_USER" >/dev/null 2>&1 || true
  fi
  if [ "${PREFIX_CREATED:-0}" = "1" ]; then
    rm -rf "$phys_prefix"
  else
    rm -rf "$BACKUP_DIR"
  fi
  warn "回滚完成：未保留半成品服务/单元/运行环境（原安装若存在已恢复）"
}

run_install() {
  install_validate
  resolve_effective_config
  if [ "$DRY_RUN" = "1" ]; then
    print_plan
    ok "参数与发布包校验通过（--dry-run 未安装）"
    return 0
  fi
  require_root
  if [ "$INSECURE" = "1" ]; then warn "--insecure 已启用：将不校验中心 TLS 证书（仅用于自签证书/受控测试环境）"; fi
  if [ "$NO_START" = "1" ]; then log "已指定 --no-start：安装并 enable 后不启动服务"; fi

  if [ ! -d "$phys_prefix" ]; then PREFIX_CREATED=1; mkdir -p "$phys_prefix" || die "无法创建安装目录: $phys_prefix" 1; fi
  chmod 755 "$phys_prefix" 2>/dev/null || true
  BACKUP_DIR="$phys_prefix/.install-backup.$$"
  mkdir -p "$BACKUP_DIR"
  TRANSACTION_ACTIVE=1

  # 备份旧状态（供失败回滚）
  if [ -f "$unit_file" ]; then cp "$unit_file" "$BACKUP_DIR/sulan-probe.service"; fi
  if [ -f "$phys_prefix/probe.env" ]; then cp -p "$phys_prefix/probe.env" "$BACKUP_DIR/probe.env"; fi
  if [ -f "$phys_prefix/install-probe.sh" ]; then cp -p "$phys_prefix/install-probe.sh" "$BACKUP_DIR/install-probe.sh"; fi
  if [ -d "$phys_prefix/ca" ]; then cp -R "$phys_prefix/ca" "$BACKUP_DIR/ca"; fi
  if [ -d "$phys_data" ]; then
    mkdir -p "$BACKUP_DIR/data"
    for nf in node.json config.json queue.db queue.db-wal queue.db-shm; do
      if [ -f "$phys_data/$nf" ]; then cp -p "$phys_data/$nf" "$BACKUP_DIR/data/$nf"; fi
    done
  else
    DATA_CREATED=1
  fi

  # TLS CA 落盘（供注册与运行期使用）
  if [ -n "$CA_CERT" ]; then
    mkdir -p "$phys_prefix/ca"; cp "$CA_CERT" "$phys_prefix/ca/center-ca.pem"; chmod 755 "$phys_prefix/ca"; chmod 644 "$phys_prefix/ca/center-ca.pem"
    chown root:root "$phys_prefix/ca" "$phys_prefix/ca/center-ca.pem" 2>/dev/null || true
    NEW_CA_INSTALLED=1
  fi

  if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
    WAS_ACTIVE=1
    log "停止旧服务 $SERVICE_NAME ..."
    systemctl stop "$SERVICE_NAME" || die "无法停止已有 $SERVICE_NAME 服务" 1
  fi

  log "准备发布内容 ..."
  STAGE_PARENT="$phys_prefix/.staging.$$"
  local stage_app="$STAGE_PARENT/app"
  mkdir -p "$stage_app"
  cp -a "$PKG_ROOT/backend" "$stage_app/backend"
  mkdir -p "$stage_app/deploy"
  cp -a "$PKG_ROOT/deploy/probe" "$stage_app/deploy/probe"
  for f in VERSION RELEASE.json requirements.txt requirements.lock README.md LICENSE; do
    if [ -f "$PKG_ROOT/$f" ]; then cp "$PKG_ROOT/$f" "$stage_app/$f"; fi
  done
  [ -f "$stage_app/LICENSE" ] || die "探针包缺少 LICENSE（MPL-2.0），拒绝安装" 1
  find "$stage_app" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$stage_app" -type f \( -name '*.pyc' -o -name '*.pyo' \) -delete 2>/dev/null || true
  if [ -n "$(find "$stage_app" -name '*.pyc' -print -quit 2>/dev/null)" ]; then die "暂存目录存在字节码残留，拒绝继续" 1; fi

  # 创建虚拟环境并离线安装依赖
  local version_id new_id
  version_id="$(tr -cd 'A-Za-z0-9._-' < "$stage_app/VERSION" 2>/dev/null || true)"
  [ -n "$version_id" ] || version_id="1.0.0"
  new_id="${version_id}-$(date -u +%Y%m%d%H%M%S)-$$"
  NEW_VENV="$phys_prefix/venvs/$new_id"
  mkdir -p "$phys_prefix/venvs"
  log "创建离线运行环境（Python $PY_VER，wheelhouse/$ARCH）..."
  "$PYTHON_BIN" -m venv "$NEW_VENV" || die "创建 Python 虚拟环境失败（请确认已安装 python3-pip / venv）" 1
  [ -x "$NEW_VENV/bin/python" ] || die "虚拟环境创建后缺少 bin/python" 1
  local req_file="$stage_app/requirements.lock"
  [ -f "$req_file" ] || req_file="$stage_app/requirements.txt"
  "$NEW_VENV/bin/python" -m pip install --disable-pip-version-check --no-input --no-index --find-links "$PKG_ROOT/wheelhouse/$ARCH" --only-binary=:all: --no-cache-dir --no-compile -r "$req_file" || die "离线依赖安装失败（请确认 wheelhouse/$ARCH 与 Python $PY_VER 匹配）" 1
  log "校验离线运行环境 ..."
  if ! PYTHONPATH="$stage_app/backend" "$NEW_VENV/bin/python" -B -c 'import fastapi, httpx, pydantic, sqlalchemy, probe; import probe.agent; print("probe-runtime-ok")' >/dev/null 2>&1; then
    die "离线运行环境导入校验失败（wheelhouse 缺少依赖或与 Python $PY_VER 不匹配）" 1
  fi
  find "$NEW_VENV" -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true
  find "$NEW_VENV" -type f -name '*.pyc' -delete 2>/dev/null || true
  chmod -R a+rX "$NEW_VENV" 2>/dev/null || true

  # 注册（首次或已有节点校验）
  # 先创建/复用专用用户，确保注册后数据目录 chown 与后续服务运行用户可用
  if ! id -u "$PROBE_USER" >/dev/null 2>&1; then
    log "创建系统用户 $PROBE_USER ..."
    useradd --system --home-dir "$DATA_DIR" --shell /sbin/nologin --user-group "$PROBE_USER" >/dev/null 2>&1 || die "创建系统用户 $PROBE_USER 失败" 1
    USER_CREATED=1
  fi
  if [ "$REUSE_NODE" = "0" ]; then
    if [ ! -d "$phys_data" ]; then mkdir -p "$phys_data"; chmod 700 "$phys_data"; DATA_CREATED=1; fi
    if [ -n "$TOKEN_FILE" ]; then TOKEN_PATH="$TOKEN_FILE"; else
      TMP_TOKEN="$(mktemp "${TMPDIR:-/tmp}/sulan-probe-token.XXXXXX")"
      chmod 600 "$TMP_TOKEN"
      printf '%s' "$PROBE_ENROLL_TOKEN" > "$TMP_TOKEN"
      TOKEN_PATH="$TMP_TOKEN"
    fi
    log "首次注册探针到中心 $CENTER（节点: $ENROLL_NAME）..."
    local -a enroll_env enroll_cmd
    enroll_env=( "PROBE_BACKEND_DIR=$stage_app/backend" "PROBE_DATA_DIR=$phys_data" "PROBE_PYTHON=$NEW_VENV/bin/python" "PYTHONDONTWRITEBYTECODE=1" )
    if [ "$TLS_MODE" = "ca" ]; then enroll_env+=( "PROBE_CA_CERT=$CA_ENV_PATH" ); elif [ "$TLS_MODE" = "insecure" ]; then enroll_env+=( "PROBE_TLS_INSECURE=1" ); fi
    enroll_cmd=( "$NEW_VENV/bin/python" -B "$stage_app/deploy/probe/probe_entry.py" enroll --center "$CENTER" --name "$ENROLL_NAME" --token-file "$TOKEN_PATH" --data-dir "$phys_data" )
    if [ -n "$GROUP_NAME" ]; then enroll_cmd+=( --group-name "$GROUP_NAME" ); fi
    if [ -n "$CAPTURE_INTERFACE" ]; then enroll_cmd+=( --capture-interface "$CAPTURE_INTERFACE" ); fi
    if [ -n "$HOSTNAME_OPT" ]; then enroll_cmd+=( --hostname "$HOSTNAME_OPT" ); fi
    if ! env -u NDR_ENROLL_TOKEN -u PROBE_ENROLL_TOKEN -u PROBE_ENROLL_TOKEN_FILE "${enroll_env[@]}" "${enroll_cmd[@]}"; then
      die "探针注册失败：请检查中心地址可达性、令牌有效性/使用次数，以及 --ca-cert 或 --insecure 的 TLS 设置" 1
    fi
    [ -f "$phys_data/node.json" ] || die "注册后未生成节点凭据文件: $phys_data/node.json" 1
  else
    if [ -d "$phys_data" ]; then DATA_CREATED=0; fi
    log "检测到已注册节点（$ENROLL_NAME，中心一致），保留节点身份，跳过注册"
  fi
  [ -d "$phys_data" ] || { mkdir -p "$phys_data"; DATA_CREATED=1; }
  chmod 700 "$phys_data"
  if [ -f "$phys_data/node.json" ]; then chmod 600 "$phys_data/node.json"; fi
  chown -R "$PROBE_USER:$PROBE_USER" "$phys_data" 2>/dev/null || die "设置数据目录属主失败: $phys_data" 1

  # 原子切换 app 目录
  if [ -d "$phys_prefix/app" ]; then
    rm -rf "$BACKUP_DIR/app"
    mv "$phys_prefix/app" "$BACKUP_DIR/app"
    OLD_APP_MOVED=1
  fi
  mv "$stage_app" "$phys_prefix/app"
  NEW_APP_INSTALLED=1
  chmod -R a+rX "$phys_prefix/app" 2>/dev/null || true
  rm -rf "$STAGE_PARENT"

  # 写 probe.env (0600 root:root)，不含令牌
  local env_tmp="$phys_prefix/.probe.env.tmp.$$"
  {
    printf '# Sulan NDR Probe environment (generated by install-probe.sh at %s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '# 令牌不在此文件中；节点凭据位于 %s（600，%s 所有）\n' "$phys_data" "$PROBE_USER"
    printf 'PROBE_DATA_DIR=%s\n' "$phys_data"
    printf 'PROBE_CENTER_URL=%s\n' "$CENTER"
    printf 'PROBE_NAME=%s\n' "$ENROLL_NAME"
    printf 'PROBE_BACKEND_DIR=%s\n' "$phys_prefix/app/backend"
    printf 'PROBE_PYTHON=%s\n' "$NEW_VENV/bin/python"
    printf 'PROBE_CAPTURE_MODE=%s\n' "$CAPTURE_MODE"
    printf 'NDR_EDITION=release\n'
    if [ -n "$CAPTURE_INTERFACE" ]; then printf 'PROBE_CAPTURE_INTERFACE=%s\n' "$CAPTURE_INTERFACE"; fi
    if [ -n "$PCAP_PATH" ]; then printf 'PROBE_PCAP=%s\n' "$PCAP_PATH"; fi
    if [ "$TLS_MODE" = "ca" ]; then printf 'PROBE_CA_CERT=%s\n' "$CA_ENV_PATH"; fi
    if [ "$TLS_MODE" = "insecure" ]; then printf 'PROBE_TLS_INSECURE=1\n'; fi
    printf 'PROBE_ENV_FILE=%s\n' "$phys_prefix/probe.env"
  } > "$env_tmp"
  chmod 600 "$env_tmp"
  chown root:root "$env_tmp" 2>/dev/null || true
  mv -f "$env_tmp" "$phys_prefix/probe.env"
  NEW_ENV_INSTALLED=1

  # 渲染 systemd 单元
  mkdir -p "$unit_dir"
  local unit_tmp="$unit_dir/.sulan-probe.service.tmp.$$"
  sed -e "s|@PROBE_USER@|$PROBE_USER|g" -e "s|@PROBE_DIR@|$phys_prefix/app|g" -e "s|@ENV_FILE@|$phys_prefix/probe.env|g" -e "s|@PYTHON@|$NEW_VENV/bin/python|g" \
    "$phys_prefix/app/deploy/probe/sulan-probe.service.in" > "$unit_tmp"
  chmod 644 "$unit_tmp"
  chown root:root "$unit_tmp" 2>/dev/null || true
  mv -f "$unit_tmp" "$unit_file"
  NEW_UNIT_INSTALLED=1

  # systemd enable / start / 状态确认
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || die "systemctl daemon-reload 失败" 1
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || die "systemctl enable $SERVICE_NAME 失败" 1
    if [ "$NO_START" = "1" ]; then
      log "已启用开机启动（--no-start，不立即启动服务）"
    else
      systemctl restart "$SERVICE_NAME" || die "启动服务 $SERVICE_NAME 失败（journalctl -u $SERVICE_NAME 查看日志）" 1
      local active=0 i
      i=1
      while [ "$i" -le 15 ]; do
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then active=1; break; fi
        sleep 1
        i=$((i + 1))
      done
      [ "$active" = "1" ] || die "服务 $SERVICE_NAME 未在 15 秒内进入 active 状态（journalctl -u $SERVICE_NAME 查看日志）" 1
      log "本地状态自检 ..."
      if ! env -u NDR_ENROLL_TOKEN -u PROBE_ENROLL_TOKEN -u PROBE_ENROLL_TOKEN_FILE \
          PROBE_BACKEND_DIR="$phys_prefix/app/backend" PROBE_DATA_DIR="$phys_data" PROBE_PYTHON="$NEW_VENV/bin/python" PYTHONDONTWRITEBYTECODE=1 \
          "$NEW_VENV/bin/python" -B "$phys_prefix/app/deploy/probe/probe_entry.py" status --data-dir "$phys_data" >/dev/null; then
        die "安装后本地状态自检失败（$NEW_VENV/bin/python probe_entry.py status）" 1
      fi
    fi
  else
    if [ "$NO_START" != "1" ]; then die "系统未找到 systemctl，无法启动 $SERVICE_NAME 服务" 1; fi
    warn "系统未找到 systemctl，跳过服务 enable/start（仅文件安装完成）"
  fi

  # 成功收尾：复制安装脚本、清理旧 venv 与备份
  cp "$PKG_ROOT/install-probe.sh" "$phys_prefix/install-probe.sh"
  chmod 755 "$phys_prefix/install-probe.sh"
  chown root:root "$phys_prefix/install-probe.sh" 2>/dev/null || true
  local d
  for d in "$phys_prefix"/venvs/*; do
    [ -d "$d" ] || continue
    if [ "$d" != "$NEW_VENV" ]; then rm -rf "$d"; fi
  done
  rm -rf "$BACKUP_DIR"
  TRANSACTION_ACTIVE=0
  if [ -f "$phys_data/node.json" ]; then chmod 600 "$phys_data/node.json"; chown "$PROBE_USER:$PROBE_USER" "$phys_data/node.json" 2>/dev/null || true; fi
  if [ -n "$(find "$phys_prefix/app" -name '*.pyc' -print -quit 2>/dev/null)" ]; then warn "安装目录出现字节码文件（异常），请检查"; fi
  ok "安装完成: $PRODUCT $version_id"
  printf "  安装目录: %s\n" "$phys_prefix"
  printf "  数据目录: %s\n" "$phys_data"
  printf "  配置文件: %s (0600 root:root)\n" "$phys_prefix/probe.env"
  printf "  服务: %s（%s）\n" "$SERVICE_NAME" "$([ "$NO_START" = "1" ] && echo installed/enabled || echo active/enabled)"
  printf "  中心: %s（节点: %s）\n" "$CENTER" "$ENROLL_NAME"
  printf "  下一步: 在中心「分布式探针」确认节点在线；查看日志 journalctl -u %s -f；\n" "$SERVICE_NAME"
  printf "          状态检查 %s/install-probe.sh status；卸载 %s/install-probe.sh uninstall [--purge]\n" "$phys_prefix" "$phys_prefix"
}

# ---------------------------------------------------------------------------
# argument parsing
# ---------------------------------------------------------------------------
ACTION_SEEN=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    install|status|uninstall)
      if [ "$ACTION_SEEN" = "1" ]; then die "只能指定一个操作: $1" 2; fi
      ACTION="$1"; ACTION_SEEN=1; shift ;;
    help|-h|--help) usage; exit 0 ;;
    --center) need_val "$1" "${2:-}"; CENTER="$2"; shift 2 ;;
    --center=*) CENTER="${1#*=}"; shift ;;
    --token-file) need_val "$1" "${2:-}"; TOKEN_FILE="$2"; shift 2 ;;
    --token-file=*) TOKEN_FILE="${1#*=}"; shift ;;
    --token) die "不支持在命令行传入注册令牌（会暴露在进程列表/历史中）；请使用 --token-file FILE 或环境变量 PROBE_ENROLL_TOKEN" 2 ;;
    --name) need_val "$1" "${2:-}"; PROBE_NAME="$2"; shift 2 ;;
    --name=*) PROBE_NAME="${1#*=}"; shift ;;
    --group) need_val "$1" "${2:-}"; GROUP_NAME="$2"; shift 2 ;;
    --group=*) GROUP_NAME="${1#*=}"; shift ;;
    --interface) need_val "$1" "${2:-}"; IFACE="$2"; shift 2 ;;
    --interface=*) IFACE="${1#*=}"; shift ;;
    --hostname) need_val "$1" "${2:-}"; HOSTNAME_OPT="$2"; shift 2 ;;
    --hostname=*) HOSTNAME_OPT="${1#*=}"; shift ;;
    --prefix) need_val "$1" "${2:-}"; PREFIX="$2"; shift 2 ;;
    --prefix=*) PREFIX="${1#*=}"; shift ;;
    --data-dir) need_val "$1" "${2:-}"; DATA_DIR="$2"; shift 2 ;;
    --data-dir=*) DATA_DIR="${1#*=}"; shift ;;
    --user) need_val "$1" "${2:-}"; PROBE_USER="$2"; shift 2 ;;
    --user=*) PROBE_USER="${1#*=}"; shift ;;
    --ca-cert) need_val "$1" "${2:-}"; CA_CERT="$2"; shift 2 ;;
    --ca-cert=*) CA_CERT="${1#*=}"; shift ;;
    --insecure) INSECURE=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --purge) PURGE=1; shift ;;
    --sysroot) need_val "$1" "${2:-}"; SYSROOT="$2"; shift 2 ;;
    --sysroot=*) SYSROOT="${1#*=}"; shift ;;
    --bundle) need_val "$1" "${2:-}"; BUNDLE_PATH="$2"; shift 2 ;;
    --bundle=*) BUNDLE_PATH="${1#*=}"; shift ;;
    --) shift; if [ "$#" -gt 0 ]; then die "无法识别的参数: $1（--help 查看用法）" 2; fi ;;
    -*) die "未知选项: $1（--help 查看用法）" 2 ;;
    *) die "无法识别的参数: $1（--help 查看用法）" 2 ;;
  esac
done

validate_common
resolve_bundle
case "$ACTION" in
  status) run_status ;;
  uninstall) run_uninstall ;;
  install) run_install ;;
  *) usage; exit 2 ;;
esac
