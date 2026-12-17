#!/usr/bin/env bash
# 溯澜 NDR 部署公共函数库（install.sh 与 scripts/*.sh 共用）
# 仅定义函数与变量，不产生副作用；支持 bash 4+ / openEuler 24.03 bash 5.1。
if [ "${_NDR_COMMON_SH_LOADED:-0}" = "1" ]; then
  return 0 2>/dev/null || true
fi
_NDR_COMMON_SH_LOADED=1

NDR_PRODUCT="Sulan NDR"
NDR_UNIT="sulan-ndr.service"
NDR_UNIT_NAME="sulan-ndr"
NDR_DEFAULT_INSTALL_DIR="/opt/sulan-ndr"
NDR_DEFAULT_PORT="9443"
NDR_USER_DEFAULT="ndr"
NDR_LOG_FILE=""
NDR_HEALTH_BODY=""

_ndr_ts() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

_ndr_emit() {
  printf '%s\n' "$1"
  if [ -n "${NDR_LOG_FILE:-}" ]; then
    printf '%s\n' "$1" >> "$NDR_LOG_FILE" 2>/dev/null || true
  fi
}

log_info()  { _ndr_emit "$(_ndr_ts) [INFO ] $*"; }
log_ok()    { _ndr_emit "$(_ndr_ts) [ OK  ] $*"; }
log_warn()  {
  local m
  m="$(_ndr_ts) [WARN ] $*"
  printf '%s\n' "$m" >&2
  if [ -n "${NDR_LOG_FILE:-}" ]; then printf '%s\n' "$m" >> "$NDR_LOG_FILE" 2>/dev/null || true; fi
}
log_error() {
  local m
  m="$(_ndr_ts) [ERROR] $*"
  printf '%s\n' "$m" >&2
  if [ -n "${NDR_LOG_FILE:-}" ]; then printf '%s\n' "$m" >> "$NDR_LOG_FILE" 2>/dev/null || true; fi
}

die() {
  local code="${2:-1}"
  log_error "$1"
  exit "$code"
}

# 把外部命令输出写入部署日志（不刷屏）；失败由调用方处理
run_logged() {
  if [ -n "${NDR_LOG_FILE:-}" ]; then
    "$@" >>"$NDR_LOG_FILE" 2>&1
  else
    "$@"
  fi
}

# 运行一个步骤；失败时打印日志末尾
run_step() {
  local desc="$1"
  shift
  local rc=0
  log_info "$desc"
  run_logged "$@" || rc=$?
  if [ "$rc" -ne 0 ]; then
    log_error "$desc 失败（退出码 ${rc}）"
    if [ -n "${NDR_LOG_FILE:-}" ] && [ -s "$NDR_LOG_FILE" ]; then
      log_error "日志末尾 20 行（完整日志：$NDR_LOG_FILE）："
      tail -n 20 "$NDR_LOG_FILE" | while IFS= read -r line; do log_error "    $line"; done
    fi
    return "$rc"
  fi
  return 0
}

ndr_arch() {
  local m
  m="${NDR_FORCE_ARCH:-$(uname -m 2>/dev/null || echo unknown)}"
  case "$m" in
    x86_64|amd64|x64) printf 'x86_64' ;;
    aarch64|arm64) printf 'aarch64' ;;
    *) printf 'unsupported:%s' "$m" ;;
  esac
}

# 读取 /etc/os-release 字段（sysroot 模式下读 ${SYSROOT}/etc/os-release）
ndr_os_field() {
  local key="$1" file="${SYSROOT:-}/etc/os-release"
  [ -r "$file" ] || return 1
  ( . "$file" >/dev/null 2>&1 || true; eval "printf '%s' \"\${${key}:-}\"" )
}

ndr_os_is_openeuler() {
  local id ver
  id="$(ndr_os_field ID | tr '[:upper:]' '[:lower:]')"
  ver="$(ndr_os_field VERSION_ID)"
  [ "$id" = "openeuler" ] || return 1
  case "$ver" in 24.03*) return 0 ;; esac
  return 1
}

ndr_now_utc() { date -u '+%Y-%m-%dT%H:%M:%SZ'; }

ndr_validate_port() {
  local p="$1"
  case "$p" in ''|*[!0-9]*) return 1 ;; esac
  [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || return 1
  return 0
}

# 合并更新 env 文件中的 KEY=VALUE（保留其它行；权限 600）
ndr_env_set() {
  local file="$1" key="$2" val="$3" tmp
  mkdir -p "$(dirname "$file")"
  touch "$file"
  tmp="$(mktemp "${file}.XXXXXX")"
  grep -v "^[[:space:]]*${key}=" "$file" > "$tmp" 2>/dev/null || : > "$tmp"
  printf '%s=%s\n' "$key" "$val" >> "$tmp"
  mv "$tmp" "$file"
  chmod 600 "$file" 2>/dev/null || true
}

ndr_env_get() {
  local file="$1" key="$2" line
  [ -r "$file" ] || return 1
  line="$(grep -m1 "^[[:space:]]*${key}=" "$file" 2>/dev/null || true)"
  [ -n "$line" ] || return 1
  printf '%s' "${line#*=}"
}

# 只读检测本地 SQLite 中初始管理员账号的状态（不读取、不回显任何口令/散列）：
#   none    - 数据库或 users 表不存在，或 users 表为空（bootstrap 将创建初始管理员）
#   pending - admin 存在且 must_change_password=1（尚未完成首次改密）
#   changed - admin 存在且已完成首次改密，或存在其它用户但无 admin 行（不覆盖/不重置）
#   unknown - 无法读取（缺少 Python 或数据库不可读）；调用方应保守处理，不生成新口令
ndr_admin_password_state() {
  local db="$1" py="${2:-python3}"
  [ -f "$db" ] || { printf 'none'; return 0; }
  if [ ! -x "$py" ] && ! command -v "$py" >/dev/null 2>&1; then
    printf 'unknown'; return 0
  fi
  local state=""
  state="$("$py" - "$db" <<'PY' 2>/dev/null || true
import sqlite3, sys

path = sys.argv[1]
state = "unknown"
try:
    con = sqlite3.connect(path)
    try:
        has_table = con.execute(
            "select 1 from sqlite_master where type='table' and name='users'"
        ).fetchone()
        if not has_table:
            state = "none"
        else:
            total = con.execute("select count(*) from users").fetchone()[0]
            if not total:
                state = "none"
            else:
                row = con.execute(
                    "select must_change_password from users where username='admin' limit 1"
                ).fetchone()
                if row is None:
                    state = "changed"
                else:
                    try:
                        state = "pending" if int(row[0] or 0) else "changed"
                    except Exception:
                        state = "pending"
    finally:
        con.close()
except Exception:
    state = "unknown"
print(state)
PY
)"
  case "$state" in none|pending|changed) printf '%s' "$state" ;; *) printf 'unknown' ;; esac
}

# 读取 JSON 顶层字符串字段（优先 python3，回退 grep；失败返回默认值）
ndr_json_get() {
  local file="$1" key="$2" def="${3:-}" out=""
  [ -r "$file" ] || { printf '%s' "$def"; return 1; }
  if command -v python3 >/dev/null 2>&1; then
    out="$(python3 - "$file" "$key" "$def" <<'PY' 2>/dev/null || true
import json, sys
path, key, default = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, encoding="utf-8") as f:
        obj = json.load(f)
except Exception:
    obj = None
cur = obj
for part in key.split("."):
    if isinstance(cur, dict) and part in cur:
        cur = cur[part]
    else:
        cur = default
        break
if cur is None:
    cur = default
if isinstance(cur, bool):
    print("true" if cur else "false")
elif isinstance(cur, (str, int, float)):
    print(cur)
else:
    print(json.dumps(cur, ensure_ascii=False))
PY
)"
  fi
  if [ -z "$out" ]; then
    out="$(grep -o "\"${key}\"[[:space:]]*:[[:space:]]*\"[^\"]*\"" "$file" 2>/dev/null | head -1 | sed -e 's/^[^:]*:[[:space:]]*"//' -e 's/"$//' || true)"
  fi
  [ -n "$out" ] || out="$def"
  printf '%s' "$out"
}

# 写入/更新 JSON 字符串字段：ndr_write_json <file> key=value ...
ndr_write_json() {
  local file="$1"
  shift
  command -v python3 >/dev/null 2>&1 || die "需要 python3 写入 ${file}" 1
  python3 - "$file" "$@" <<'PY'
import json, os, sys
path = sys.argv[1]
pairs = sys.argv[2:]
data = {}
if os.path.isfile(path):
    try:
        with open(path, encoding="utf-8") as f:
            loaded = json.load(f)
        if isinstance(loaded, dict):
            data = loaded
    except Exception:
        data = {}
for pair in pairs:
    if "=" not in pair:
        continue
    key, value = pair.split("=", 1)
    cur = data
    parts = key.split(".")
    for part in parts[:-1]:
        if not isinstance(cur.get(part), dict):
            cur[part] = {}
        cur = cur[part]
    cur[parts[-1]] = value
tmp = path + ".tmp"
with open(tmp, "w", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.replace(tmp, path)
PY
}

ndr_random_password() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import secrets; print(secrets.token_urlsafe(18))'
  else
    head -c 18 /dev/urandom | base64 | tr -d '=+/\n' | cut -c1-24
  fi
}

# 把版本/构建号注入前端 dist（version.json + index.html meta），保证 /version 与页面一致
ndr_inject_frontend_version() {
  local dist="$1" version="$2" build="$3"
  [ -d "$dist" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$dist" "$version" "$build" <<'PY'
import json, pathlib, re, sys
dist = pathlib.Path(sys.argv[1])
version, build = sys.argv[2], sys.argv[3]
(dist / "version.json").write_text(
    json.dumps({"version": version, "build": build}, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
idx = dist / "index.html"
if idx.is_file():
    html = idx.read_text(encoding="utf-8")
    tags = {
        "ndr-version": '<meta name="ndr-version" content="%s">' % version,
        "ndr-build": '<meta name="ndr-build" content="%s">' % build,
    }
    for name, tag in tags.items():
        pattern = r'<meta\s+name="%s"[^>]*>' % re.escape(name)
        if re.search(pattern, html):
            html = re.sub(pattern, tag, html)
        elif "</head>" in html:
            html = html.replace("</head>", "    %s\n  </head>" % tag, 1)
        else:
            html = tag + "\n" + html
    idx.write_text(html, encoding="utf-8")
PY
}

ndr_curl() { curl -k -sS --max-time 3 "$@" 2>/dev/null || true; }

# 健康检查：GET https://127.0.0.1:<port>/api/v1/health，要求 status=ok 且 version 匹配（如指定）
ndr_health_check() {
  local port="$1" expected="${2:-}" timeout="${NDR_HEALTH_TIMEOUT:-60}" i=0 body
  while [ "$i" -lt "$timeout" ]; do
    body="$(ndr_curl "https://127.0.0.1:${port}/api/v1/health")"
    if [ -n "$body" ] && printf '%s' "$body" | grep -q '"status"[[:space:]]*:[[:space:]]*"ok"'; then
      if [ -z "$expected" ] || printf '%s' "$body" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"${expected}\""; then
        NDR_HEALTH_BODY="$body"
        log_ok "健康检查通过（https://127.0.0.1:${port}/api/v1/health）：$body"
        return 0
      fi
    fi
    i=$((i + 1))
    sleep 1
  done
  log_error "健康检查未通过（https://127.0.0.1:${port}/api/v1/health，期望版本 ${expected:-任意}，${timeout}s 内未就绪）"
  return 1
}

ndr_fetch_version() { ndr_curl "https://127.0.0.1:${1}/api/v1/version"; }

ndr_check_version() {
  local port="$1" expected="$2" body
  body="$(ndr_fetch_version "$port")"
  if [ -z "$body" ]; then
    log_error "无法获取 /api/v1/version（https://127.0.0.1:${port}）"
    return 1
  fi
  if ! printf '%s' "$body" | grep -q "\"version\"[[:space:]]*:[[:space:]]*\"${expected}\""; then
    log_error "/api/v1/version 版本与期望不一致：期望 ${expected}，实际：$body"
    return 1
  fi
  log_ok "版本校验通过：$body"
  return 0
}

# 安全切换 current 链接（真实 Linux 为符号链接；Windows 测试环境由 mock ln 创建目录副本）
switch_current() {
  local rel="$1" link="$CURRENT_LINK" tmp
  tmp="$INSTALL_HOME/.current.new.$$"
  rm -rf "$tmp"
  ln -sfn "$rel" "$tmp" || die "创建 current 链接失败（${rel}）" 1
  if [ ! -L "$tmp" ] && [ ! -d "$tmp" ]; then
    die "创建 current 链接失败（${rel}）" 1
  fi
  rm -rf "$link"
  mv "$tmp" "$link" || die "切换 current 失败" 1
}

# 生成 /usr/local/bin/ndrctl 包装命令
write_ndrctl_wrapper() {
  local path="${SYSROOT}/usr/local/bin/ndrctl"
  mkdir -p "$(dirname "$path")"
  printf '#!/usr/bin/env bash\n# 溯澜 NDR 运维命令（由 install.sh 生成；安装目录: %s）\nexec bash "%s/install.sh" --install-dir "%s" "$@"\n' "$INSTALL_HOME" "$INSTALL_HOME" "$INSTALL_HOME" > "$path"
  chmod 755 "$path" 2>/dev/null || true
  NDRCTL_PATH="$path"
}

# 仅保留最近 N 个发布目录（不删 current 指向、旧版本回滚点与当前新版本）
prune_releases() {
  local keep="${1:-5}" i=0 d
  while IFS= read -r d; do
    [ -n "$d" ] || continue
    d="${d%/}"
    i=$((i + 1))
    [ "$i" -le "$keep" ] && continue
    [ -n "${REL_DIR:-}" ] && [ "$d" = "$REL_DIR" ] && continue
    [ -n "${OLD_RELEASE_DIR:-}" ] && [ "$d" = "$OLD_RELEASE_DIR" ] && continue
    log_info "清理旧发布目录: $d"
    rm -rf "$d"
  done < <(ls -1dt "$RELEASES_DIR"/*/ 2>/dev/null || true)
}

# 备份保留策略清理：委托 deploy/backup.py prune 执行（按类别数量 / 最大年龄 / 总大小）。
# 用法: prune_backups [备份目录] [backup.py 路径] [额外保护的备份文件...]
# 仅管理 backup_* / pre_upgrade_* / pre_restore_* 命名的本工具备份，绝不删除其它文件；
# 永远保留最新一份备份、最新一份恢复安全备份与额外保护项。
# 清理失败只告警，不影响备份/升级/恢复主流程（调用方无需再 || true）。
prune_backups() {
  local dir="${1:-${BACKUPS_DIR:-}}" tool="${2:-}" out p
  if [ "$#" -ge 2 ]; then shift 2; else shift "$#"; fi
  [ -n "$dir" ] && [ -d "$dir" ] || return 0
  if [ -z "$tool" ] || [ ! -f "$tool" ]; then
    log_warn "跳过备份保留清理：找不到 backup.py（${tool:-未指定}）"
    return 0
  fi
  local -a args=(prune --dir "$dir")
  for p in "$@"; do
    if [ -n "$p" ]; then args+=(--protect "$p"); fi
  done
  if ! out="$(python3 "$tool" "${args[@]}" 2>&1)"; then
    log_warn "备份保留清理失败（不影响主流程）: $out"
    return 0
  fi
  log_info "备份保留清理: $out"
  return 0
}

# 把 Windows 盘符路径（C:/...）转换为 POSIX 路径，避免 MSYS/GNU tar 把 "C:" 误判为远程主机；
# 原生 Linux 下 cygpath 不存在，原样返回。
posix_path() {
  local p="$1"
  case "$p" in
    [A-Za-z]:/*)
      if command -v cygpath >/dev/null 2>&1; then cygpath -u "$p" 2>/dev/null || printf '%s' "$p"; else printf '%s' "$p"; fi ;;
    *) printf '%s' "$p" ;;
  esac
}
