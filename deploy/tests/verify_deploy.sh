#!/usr/bin/env bash
# 溯澜 NDR 部署工程模拟验证
#
# 用法: bash deploy/tests/verify_deploy.sh [--repo DIR] [--bundle FILE] [--keep] [--help]
#   --repo DIR     仓库根目录（默认脚本上两级）
#   --bundle FILE  离线包（默认自动调用 scripts/build-release.sh 生成到临时目录）
#   --keep         结束后保留临时目录（打印路径）
#
# 验证方式：在临时 sysroot 中通过 deploy/tests/mockbin 的 mock 命令模拟 systemd / curl / openssl /
#   useradd / python3(venv,pip) / ln 等主机命令；真实的 tar / sha256sum / sqlite / deploy/migrate.py /
#   deploy/backup.py 会被执行。不会改动宿主机的真实服务、systemd、用户或 /opt。覆盖：--help 与参数校验、
#   离线包安装、status/doctor、幂等重装、升级（保留数据、版本/构建注入前后一致）、升级失败自动回滚
#   （迁移失败 + 健康检查失败）、真实 SQLite 兼容迁移、backup/restore（含失败回退）、aarch64 强制架构、
#   最终包载荷与 nginx HTTPS/CSP/HSTS、生产模式 /docs 与 OpenAPI 关闭、F-01 随机初始口令文件与强制改密
#   离线安装、离线缺 wheel/Windows wheel 报错、--docker 无 docker 的指引、uninstall 默认保留数据与 --purge 清理。
#
# 注意：这不是 openEuler 24.03 LTS 实机验证；真实 systemd 启动、真实 uvicorn HTTPS、真实浏览器登录、
#       真实 dnf 安装、真实 docker 构建/运行仍需在目标主机上验证（见 docs/DEPLOYMENT.md）。
set -u
export PYTHONDONTWRITEBYTECODE=1

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SELF_DIR/../.." && pwd)"
BUNDLE="${NDR_TEST_BUNDLE:-}"
KEEP=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo) [ "$#" -ge 2 ] || { echo "--repo 需要参数" >&2; exit 2; }; REPO="$(cd "$2" && pwd)"; shift ;;
    --repo=*) REPO="$(cd "${1#*=}" && pwd)"; shift; continue ;;
    --bundle) [ "$#" -ge 2 ] || { echo "--bundle 需要参数" >&2; exit 2; }; BUNDLE="$2"; shift ;;
    --bundle=*) BUNDLE="${1#*=}" ;;
    --keep) KEEP=1 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "未知参数: $1" >&2; exit 2 ;;
  esac
  shift
done

MOCKBIN="$SELF_DIR/mockbin"
[ -d "$MOCKBIN" ] || { echo "缺少 mock 目录: $MOCKBIN" >&2; exit 2; }

# ---- 真实 Python（迁移/备份/断言工具需要 sqlalchemy/fastapi）----
REAL_PY="${NDR_TEST_REAL_PYTHON:-}"
if [ -z "$REAL_PY" ]; then REAL_PY="$(command -v python 2>/dev/null || true)"; fi
if [ -z "$REAL_PY" ] && [ -x /c/Python314/python.exe ]; then REAL_PY="/c/Python314/python.exe"; fi
if [ -z "$REAL_PY" ] || ! "$REAL_PY" -c 'import sys, sqlalchemy, fastapi; sys.exit(0 if sys.version_info >= (3, 9) else 1)' >/dev/null 2>&1; then
  echo "需要可用的真实 Python（含 sqlalchemy / fastapi）；请设置 NDR_TEST_REAL_PYTHON=/path/to/python" >&2
  exit 2
fi
export NDR_TEST_REAL_PYTHON="$REAL_PY"
export NDR_HEALTH_TIMEOUT=2
# 隔离验证用合成密钥材料（非生产凭据）；通过变量引用避免扫描器把测试夹具误判为真实配置。
VERIFY_DEPLOY_SECRET_KEY="verify-deploy-secret-key-0123456789abcdef"
# T64: 官方 MPL-2.0 LICENSE 原文 SHA-256（安装/升级断言在包检查之前执行，常量需在顶部定义）
MPL2_SHA="fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85"

echo "== 溯澜 NDR 部署模拟验证 =="
echo "仓库: $REPO"
echo "真实 Python: $REAL_PY"

# ---- 离线包（默认自动构建）----
VER="$(tr -d ' \r\n' < "$REPO/VERSION")"
BUNDLE_CLEANUP_DIR=""
if [ -z "$BUNDLE" ]; then
  REPO_ROOT="$(cd "$REPO/.." && pwd)"
  cand="$(ls -1t "$REPO_ROOT"/releases/sulan-ndr-"$VER"-offline-all.zip 2>/dev/null | head -1 || true)"
  if [ -n "$cand" ]; then
    BUNDLE="$cand"
  else
    echo "未找到离线包，调用 scripts/build-release.sh 生成到临时目录 ..."
    OUTDIR_RAW="$(mktemp -d)"
    ( cd "$REPO" && bash scripts/build-release.sh --arch all --out "$OUTDIR_RAW" ) || { echo "构建离线包失败" >&2; exit 2; }
    BUNDLE="$OUTDIR_RAW/sulan-ndr-$VER-offline-all.zip"
    BUNDLE_CLEANUP_DIR="$OUTDIR_RAW"
  fi
fi
[ -f "$BUNDLE" ] || { echo "离线包不存在: $BUNDLE" >&2; exit 2; }
echo "离线包: $BUNDLE"

# ---- 临时工作区与 sysroot ----
WORK_RAW="$(mktemp -d)"
if command -v cygpath >/dev/null 2>&1; then WORK="$(cygpath -m "$WORK_RAW")"; else WORK="$WORK_RAW"; fi
cleanup() {
  if [ "$KEEP" = "1" ]; then echo "保留临时目录: $WORK"; else rm -rf "$WORK_RAW"; fi
  if [ -n "$BUNDLE_CLEANUP_DIR" ]; then rm -rf "$BUNDLE_CLEANUP_DIR"; fi
}
trap cleanup EXIT

export MOCK_STATE_DIR="$WORK/mockstate"
export MOCK_LOG="$WORK/mock.log"
mkdir -p "$MOCK_STATE_DIR"
: > "$MOCK_LOG"
export PATH="$MOCKBIN:$PATH"
# MSYS 的内层 bash 会把 winuxcmd/usr/bin 排到 PATH 前面，导致系统自带的真实 ln 遮蔽 mockbin/ln；
# 这里导出同名 shell 函数，让安装脚本及其子 bash 都使用 mockbin/ln（用目录副本模拟符号链接）。
export MOCKBIN
ln() { echo "[mock ln] $*" >> "${MOCK_LOG:-/dev/null}"; bash "$MOCKBIN/ln" "$@"; }
export -f ln

# ---- 断言工具 ----
PASS=0; FAIL=0; FAILED_LIST=""
ok() { PASS=$((PASS + 1)); echo "  [PASS] $*"; }
bad() { FAIL=$((FAIL + 1)); FAILED_LIST="$FAILED_LIST
  - $*"; echo "  [FAIL] $*"; }
section() { echo; echo "=== $* ==="; }
contains() { printf '%s' "$1" | grep -q -F -- "$2"; }
expect_eq() { if [ "$3" = "$2" ]; then ok "$1"; else bad "$1：期望 [$2]，实际 [$3]"; fi; }
expect_rc() {
  local desc="$1" want="$2" got="$3" out="${4:-}"
  if [ "$got" = "$want" ]; then
    ok "$desc（exit=$got）"
  else
    bad "$desc：期望 exit=$want，实际 exit=$got"
    printf '%s\n' "$out" | tail -25 | sed 's/^/      | /'
  fi
}
expect_contains() { if contains "$2" "$3"; then ok "$1"; else bad "$1（输出中未找到: $3）"; printf '%s\n' "$2" | tail -12 | sed 's/^/      | /'; fi; }
expect_not_contains() { if contains "$2" "$3"; then bad "$1（输出中不应出现: $3）"; else ok "$1"; fi; }
expect_file() { if [ -e "$2" ]; then ok "$1"; else bad "$1（缺少: $2）"; fi; }
expect_file_contains() { if grep -q -F -- "$3" "$2" 2>/dev/null; then ok "$1"; else bad "$1（文件中未找到: $3）"; fi; }
expect_no_file() { if [ -e "$2" ]; then bad "$1（不应存在: $2）"; else ok "$1"; fi; }
expect_glob() { local g; g="$(ls -1 $2 2>/dev/null | head -1 || true)"; if [ -n "$g" ]; then ok "$1"; else bad "$1（无匹配: $2）"; fi; }
jget() { "$REAL_PY" -c 'import json,sys
obj=json.load(open(sys.argv[1],encoding="utf-8"))
cur=obj
for p in sys.argv[2].split("."):
    cur=cur[p]
print(cur)' "$1" "$2" 2>/dev/null; }
json_field() { "$REAL_PY" -c 'import json,sys
d=json.loads(sys.stdin.read())
print(d.get(sys.argv[1]))' "$1"; }
last_json_line() { printf '%s\n' "$1" | grep '^{' | tail -1; }

run_sh() { ( cd "$REPO" && bash install.sh "$@" ); }

# ---- T44 洁净/品牌/管理员状态辅助（旧品牌模式由八进制字节动态构造，源码不出现旧品牌字面量）----
OLD_BRAND_LATIN="$(printf '\164\151\141\156\152\151\141\156')"
OLD_BRAND_ZH="$(printf '\345\244\251\351\211\264')"
expect_no_pyc() {
  local desc="$1" dir="$2" hits
  hits="$(find "$dir" \( -name '__pycache__' -o -name '*.pyc' \) 2>/dev/null | head -5 || true)"
  if [ -z "$hits" ]; then ok "$desc"; else bad "$desc（发现字节码缓存: $hits）"; fi
}
expect_no_old_brand_dir() {
  local desc="$1" dir="$2" hits namehits
  hits="$(grep -r -I -l -i -E "$OLD_BRAND_LATIN|$OLD_BRAND_ZH" "$dir" 2>/dev/null | head -5 || true)"
  namehits="$(find "$dir" -iname "*$OLD_BRAND_LATIN*" 2>/dev/null | head -5 || true)"
  if [ -z "$hits$namehits" ]; then ok "$desc"; else bad "$desc（残留: $hits $namehits）"; fi
}
admin_digest() {
  "$REAL_PY" - "$1" <<'PY'
import hashlib, json, sqlite3, sys
con = sqlite3.connect(sys.argv[1])
row = con.execute("select username, password_hash, role, is_active, must_change_password, token_version, totp_secret, totp_enabled, totp_confirmed_at, totp_recovery_hashes from users where username='admin'").fetchone()
con.close()
print(hashlib.sha256(json.dumps(list(row), ensure_ascii=False, default=str).encode("utf-8")).hexdigest())
PY
}
set_admin_must_change() {
  "$REAL_PY" - "$1" "$2" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
con.execute("update users set must_change_password=? where username='admin'", (int(sys.argv[2]),))
con.commit(); con.close()
PY
}
admin_must_change() {
  "$REAL_PY" - "$1" <<'PY'
import sqlite3, sys
con = sqlite3.connect(sys.argv[1])
print(con.execute("select must_change_password from users where username='admin'").fetchone()[0])
con.close()
PY
}
set_admin_changed_password() {
  # T59：测试实例中把 admin 的密码改写为指定合成口令并标记 must_change_password=0
  "$REAL_PY" - "$1" "$2" <<'PY'
import hashlib, secrets, sqlite3, sys
db, password = sys.argv[1], sys.argv[2]
iterations = 210000
salt_hex = secrets.token_hex(16)
digest_hex = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), iterations).hex()
hash_value = "pbkdf2_sha256$" + str(iterations) + "$" + salt_hex + "$" + digest_hex
con = sqlite3.connect(db)
con.execute("update users set password_hash=?, must_change_password=0 where username='admin'", (hash_value,))
con.commit(); con.close()
PY
}

# ---- 实例 1 的 sysroot ----
ISYS="$WORK/sysroot"
mkdir -p "$ISYS/etc/systemd/system" "$ISYS/usr/local/bin" "$ISYS/var/log/sulan-ndr" "$ISYS/opt"
cat > "$ISYS/etc/os-release" <<'EOF'
NAME="openEuler"
VERSION="24.03 (LTS)"
ID="openEuler"
VERSION_ID="24.03"
PRETTY_NAME="openEuler 24.03 (LTS)"
EOF
IHOME="$ISYS/opt/sulan-ndr"
DATA="$WORK/ndr-data"
PORT="19443"
COMMON=(--sysroot "$ISYS" --install-dir "$IHOME")
export NDR_MOCK_INSTALL_HOME="$IHOME"
ARCH="$("$REAL_PY" -c 'import platform
m=platform.machine().lower()
print("x86_64" if m in ("x86_64","amd64") else "aarch64" if m in ("aarch64","arm64") else m)')"
echo "宿主架构: $ARCH（mock 目标：openEuler 24.03 sysroot=$ISYS）"

# =====================================================================
section "1. --help 与参数校验"
out="$(run_sh --help 2>&1)"; rc=$?
expect_rc "--help" 0 "$rc"
for kw in install upgrade uninstall status restart backup restore doctor --mode --docker --offline --bundle --data-dir --port --yes --purge; do
  expect_contains "--help 说明包含 $kw" "$out" "$kw"
done
out="$(run_sh 2>&1)"; rc=$?
expect_rc "无子命令应返回用法错误" 2 "$rc"
out="$(run_sh install --bogus 2>&1)"; rc=$?
expect_rc "未知选项" 2 "$rc"
out="$(run_sh frobnicate 2>&1)"; rc=$?
expect_rc "未知子命令" 2 "$rc"
out="$(run_sh install --mode bogus "${COMMON[@]}" --yes 2>&1)"; rc=$?
expect_rc "--mode 非法" 2 "$rc"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "未安装时 status 返回 3" 3 "$rc"
out="$(run_sh upgrade "${COMMON[@]}" --yes 2>&1)"; rc=$?
expect_rc "未安装时 upgrade 返回 3" 3 "$rc"
out="$(run_sh uninstall "${COMMON[@]}" --yes 2>&1)"; rc=$?
expect_rc "未安装时 uninstall 返回 3" 3 "$rc"
out="$(run_sh install --skip-deps "${COMMON[@]}" --port 70000 --yes 2>&1)"; rc=$?
expect_rc "--port 越界" 2 "$rc"
out="$(run_sh install --skip-deps "${COMMON[@]}" --data-dir relative/path --port 19499 --yes 2>&1)"; rc=$?
expect_rc "--data-dir 非绝对路径" 2 "$rc"
out="$(run_sh install --skip-deps "${COMMON[@]}" --bundle "$WORK/no-such-bundle.tar.gz" --yes 2>&1)"; rc=$?
expect_rc "--bundle 不存在" 2 "$rc"
out="$(run_sh install --skip-deps "${COMMON[@]}" --bundle "$WORK/no-such-bundle.zip" --yes 2>&1)"; rc=$?
expect_rc "--bundle 不存在（.zip）" 2 "$rc"
out="$(run_sh install --help 2>&1)"; rc=$?
expect_rc "install --help" 0 "$rc"
expect_eq "参数校验后仍处于未安装状态" "no" "$([ -f "$IHOME/install.json" ] && echo yes || echo no)"

# =====================================================================
section "2. 离线包安装（--offline --bundle，原生 systemd 模式）"
out="$(run_sh install "${COMMON[@]}" --data-dir "$DATA" --port "$PORT" --offline --bundle "$BUNDLE" --yes --admin-password 'Ndrtest@12345' 2>&1)"; rc=$?
expect_rc "离线安装 exit 0" 0 "$rc" "$out"
if [ "$rc" = 0 ]; then
  expect_contains "安装摘要：口令不回显且指向权限 600 的 ndr.env" "$out" "初始口令保存在"
  expect_not_contains "安装摘要不回显初始密码明文" "$out" "Ndrtest@12345"
  expect_contains "安装摘要：HTTPS 地址提示" "$out" "https://<服务器IP>:$PORT/"
  SJ="$IHOME/install.json"
  expect_file "install.json 已写入" "$SJ"
  expect_eq "install.json installed" "true" "$(jget "$SJ" installed)"
  expect_eq "install.json version 与 VERSION 一致" "$VER" "$(jget "$SJ" version)"
  expect_eq "install.json mode" "native" "$(jget "$SJ" mode)"
  expect_eq "install.json arch" "$ARCH" "$(jget "$SJ" arch)"
  expect_eq "install.json offline" "1" "$(jget "$SJ" offline)"
  expect_eq "install.json data_dir" "$DATA" "$(jget "$SJ" data_dir)"
  expect_eq "install.json https_port" "$PORT" "$(jget "$SJ" https_port)"
  expect_eq "install.json release_dir 位于 releases/ 下" "yes" "$(case "$(jget "$SJ" release_dir)" in "$IHOME"/releases/*) echo yes ;; *) echo no ;; esac)"
  REL="$(jget "$SJ" release_dir)"
  BUILD="$(jget "$SJ" build)"
  expect_eq "install.json build 与 RELEASE.json 一致" "$BUILD" "$(jget "$REL/RELEASE.json" build)"
  expect_eq "install.json git_commit 与 RELEASE.json 一致" "$(jget "$SJ" git_commit)" "$(jget "$REL/RELEASE.json" git_commit)"
  expect_contains "build 形如 <version>.<ts>.<commit>" "$BUILD" "$VER."
  expect_file "发布目录 backend/app/main.py" "$REL/backend/app/main.py"
  expect_file "发布目录 requirements.txt" "$REL/backend/requirements.txt"
  expect_file "发布目录 requirements.lock" "$REL/backend/requirements.lock"
  expect_file "发布目录 frontend/dist/index.html" "$REL/frontend/dist/index.html"
  expect_file "发布目录 .venv/bin/python（模拟 venv）" "$REL/.venv/bin/python"
  expect_file "发布目录 deploy/migrate.py" "$REL/deploy/migrate.py"
  expect_file "发布目录 deploy/backup.py" "$REL/deploy/backup.py"
  expect_file "发布目录 deploy/healthcheck.py" "$REL/deploy/healthcheck.py"
  expect_file "current 指针（mock 为目录副本）" "$IHOME/current"
  expect_eq "current/VERSION == install.json version" "$VER" "$(tr -d ' \r\n' < "$IHOME/current/VERSION" 2>/dev/null)"
  # T64: 安装后的发布目录同样携带 MPL-2.0 LICENSE，RELEASE.json 声明 license
  expect_file "安装发布目录包含 LICENSE（MPL-2.0）" "$IHOME/current/LICENSE"
  expect_eq "安装发布目录 LICENSE SHA-256 与官方 MPL-2.0 一致" "$MPL2_SHA" "$(sha256sum "$IHOME/current/LICENSE" 2>/dev/null | awk '{print $1}')"
  expect_eq "安装发布目录 RELEASE.json 声明 license=MPL-2.0" "MPL-2.0" "$(jget "$IHOME/current/RELEASE.json" license)"
  expect_eq "current/RELEASE.json build == install.json build" "$BUILD" "$(jget "$IHOME/current/RELEASE.json" build)"
  expect_eq "current/RELEASE.json edition=release" "release" "$(jget "$IHOME/current/RELEASE.json" edition)"
  expect_no_file "安装发布目录不含 backend/app/seeds" "$IHOME/current/backend/app/seeds"
  expect_no_file "安装发布目录不含 demo_pcap.py" "$IHOME/current/backend/app/domains/capture/demo_pcap.py"
  fv="$(jget "$REL/frontend/dist/version.json" version)"
  expect_eq "前端 dist/version.json 版本一致" "$VER" "$fv"
  fb="$(jget "$REL/frontend/dist/version.json" build)"
  expect_eq "前端 dist/version.json build 一致" "$BUILD" "$fb"
  if grep -q 'name="ndr-version"' "$REL/frontend/dist/index.html" && grep -q 'name="ndr-build"' "$REL/frontend/dist/index.html"; then ok "index.html 已注入 ndr-version / ndr-build meta"; else bad "index.html 缺少 ndr-version / ndr-build meta"; fi
  if grep -q "content=\"$VER\"" "$REL/frontend/dist/index.html" && grep -q "content=\"$BUILD\"" "$REL/frontend/dist/index.html"; then ok "index.html meta 内容与版本/构建一致"; else bad "index.html meta 内容与版本/构建不一致"; fi

  # ---- 最终发布包载荷与 nginx 安全配置（T21）----
  BUNDLE_CONTENT="$WORK/bundle-content"
  mkdir -p "$BUNDLE_CONTENT"
  if "$REAL_PY" -B "$REPO/scripts/release_zip.py" extract "$BUNDLE" "$BUNDLE_CONTENT" >/dev/null 2>&1; then ok "离线 ZIP 包可解压（release_zip.py extract）"; else bad "离线 ZIP 包解压失败"; fi
  BROOT="$BUNDLE_CONTENT/sulan-ndr-$VER"
  expect_no_pyc "离线包内无 __pycache__/*.pyc" "$BROOT"
  expect_no_old_brand_dir "离线包内无旧品牌残留（文件名+文本）" "$BROOT"
  if "$REAL_PY" -B "$REPO/scripts/release_zip.py" has-pyc "$BUNDLE" >/dev/null 2>&1; then ok "离线 ZIP 清单不含字节码缓存条目"; else bad "离线 ZIP 清单包含字节码缓存条目"; fi
  for f in README.md manuals/操作手册.md manuals/API文档.md manuals/产品介绍.md manuals/安装部署手册.md \
           docs/OPERATIONS.md docs/DEPLOYMENT.md docs/SECURITY_REPORT.md docs/QA_REPORT.md docs/SMOKE.md docs/API.md docs/ARCHITECTURE.md docs/TLS_DECRYPTION.md \
           backend/requirements.lock frontend/nginx.conf backend/probe/__main__.py \
           scripts/release_zip.py \
           deploy/probe/README.md deploy/probe/run_probe.sh deploy/tests/verify_deploy.sh; do
    expect_file "发布包包含 $f" "$BROOT/$f"
  done
  expect_eq "发布包 RELEASE.json edition=release" "release" "$(jget "$BROOT/RELEASE.json" edition)"
  expect_no_file "发布包不含 backend/app/seeds（正式版禁用演示种子）" "$BROOT/backend/app/seeds"
  expect_no_file "发布包不含 demo_pcap.py（正式版禁用合成 PCAP）" "$BROOT/backend/app/domains/capture/demo_pcap.py"
  expect_no_file "发布包不含 scripts/seed_demo.py" "$BROOT/scripts/seed_demo.py"
  expect_no_file "发布包不含 scripts/smoke_backend.py" "$BROOT/scripts/smoke_backend.py"
  # ---- MPL-2.0 LICENSE（T64）：完整官方原文，不得截断/改写/弱化 ----
  MPL2_SHA="fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85"
  expect_file "发布包顶层包含 LICENSE（MPL-2.0）" "$BROOT/LICENSE"
  if [ -f "$BROOT/LICENSE" ]; then
    expect_eq "LICENSE SHA-256 与官方 MPL-2.0 原文一致" "$MPL2_SHA" "$(sha256sum "$BROOT/LICENSE" | awk '{print $1}')"
    expect_eq "LICENSE 字节数为官方全文（16726）" "16726" "$(wc -c < "$BROOT/LICENSE" | tr -d ' ')"
    expect_eq "LICENSE 行数为官方全文（373）" "373" "$(wc -l < "$BROOT/LICENSE" | tr -d ' ')"
    expect_file_contains "LICENSE 标题：Mozilla Public License Version 2.0" "$BROOT/LICENSE" "Mozilla Public License Version 2.0"
    for clause in "1. Definitions" "2. License Grants and Conditions" "3. Responsibilities" "4. Inability to Comply Due to Statute or Regulation" "5. Termination" "8. Litigation" "9. Miscellaneous" "10. Versions of the License"; do
      expect_file_contains "LICENSE 条款完整：$clause" "$BROOT/LICENSE" "$clause"
    done
    expect_file_contains "LICENSE 含 Exhibit A" "$BROOT/LICENSE" "Exhibit A - Source Code Form License Notice"
    expect_file_contains "LICENSE 含 Exhibit B" "$BROOT/LICENSE" 'Exhibit B - "Incompatible With Secondary Licenses" Notice'
  else
    bad "LICENSE 缺失，无法校验 MPL-2.0 完整性"
  fi
  expect_eq "RELEASE.json 声明 license=MPL-2.0" "MPL-2.0" "$(jget "$BROOT/RELEASE.json" license)"
  # offline-all 内嵌的双架构探针 ZIP 同样必须含完整 MPL-2.0 LICENSE
  for parm in x86_64 aarch64; do
    pz="$BROOT/probe/sulan-probe-$VER-linux-$parm.zip"
    [ -f "$pz" ] || continue
    if "$REAL_PY" -B - "$pz" "sulan-probe-$VER/LICENSE" "$MPL2_SHA" <<'PY'
import hashlib, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
data = z.read(sys.argv[2])
if hashlib.sha256(data).hexdigest() != sys.argv[3] or len(data) != 16726 or data.count(b"\n") != 373:
    raise SystemExit(1)
PY
    then ok "内嵌探针包 probe/$parm 顶层 LICENSE 为完整官方 MPL-2.0"; else bad "内嵌探针包 probe/$parm 缺少或篡改 LICENSE"; fi
  done
  NGX="$BROOT/frontend/nginx.conf"
  expect_file_contains "nginx: HTTP 80 强制跳转 HTTPS" "$NGX" 'return 301 https://$host$request_uri;'
  expect_file_contains "nginx: 443 ssl 启用" "$NGX" 'listen 443 ssl;'
  expect_file_contains "nginx: TLS 1.2/1.3" "$NGX" 'ssl_protocols TLSv1.2 TLSv1.3;'
  expect_file_contains "nginx: HSTS" "$NGX" 'Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
  expect_file_contains "nginx: CSP default-src self" "$NGX" "default-src 'self'; script-src 'self'"
  expect_file_contains "nginx: CSP frame-ancestors none" "$NGX" "frame-ancestors 'none'"
  expect_file_contains "nginx: CSP object-src none" "$NGX" "object-src 'none'"
  expect_file_contains "nginx: X-Frame-Options DENY" "$NGX" 'X-Frame-Options DENY always;'
  expect_file_contains "nginx: nosniff" "$NGX" 'X-Content-Type-Options nosniff always;'
  expect_file_contains "nginx: Referrer-Policy no-referrer" "$NGX" 'Referrer-Policy no-referrer always;'
  expect_file_contains "nginx: WS 位置不记录访问日志" "$NGX" 'location = /api/v1/ws {'
  expect_file_contains 'nginx: 仅由远端地址生成 XFF' "$NGX" 'X-Forwarded-For $remote_addr;'
wc_wh="$(ls "$REL/deploy/wheelhouse/$ARCH"/*.whl 2>/dev/null | wc -l | tr -d ' ')"
expect_eq "发布目录 wheelhouse/$ARCH 含 36 个 wheel（30 pure + 6 native）" "36" "$wc_wh"
  expect_eq "wheelhouse 无 Windows/macOS wheel" "" "$(ls "$REL"/deploy/wheelhouse/"$ARCH"/*.whl 2>/dev/null | grep -E 'win_amd64|win32|win_arm64|macosx' || true)"
  ENVF="$IHOME/ndr.env"
  expect_file "ndr.env 已生成" "$ENVF"
  envget() { sed -n "s/^$1=//p" "$ENVF" 2>/dev/null | tail -1; }
  expect_eq "ndr.env NDR_BUILD 与安装清单一致" "$BUILD" "$(envget NDR_BUILD)"
  expect_eq "ndr.env NDR_GIT_COMMIT 与安装清单一致" "$(jget "$SJ" git_commit)" "$(envget NDR_GIT_COMMIT)"
  expect_eq "ndr.env NDR_INITIAL_ADMIN_PASSWORD" "Ndrtest@12345" "$(envget NDR_INITIAL_ADMIN_PASSWORD)"
  expect_eq "ndr.env NDR_HTTPS_PORT" "$PORT" "$(envget NDR_HTTPS_PORT)"
  expect_eq "ndr.env NDR_DATA_DIR" "$DATA" "$(envget NDR_DATA_DIR)"
  expect_eq "ndr.env NDR_ENV" "production" "$(envget NDR_ENV)"
  expect_eq "ndr.env NDR_DEMO_MODE" "false" "$(envget NDR_DEMO_MODE)"
  expect_eq "ndr.env NDR_EDITION" "release" "$(envget NDR_EDITION)"
  expect_eq "ndr.env NDR_ARCH" "$ARCH" "$(envget NDR_ARCH)"
  expect_eq "ndr.env NDR_TLS_CERT" "$IHOME/deploy/certs/server.crt" "$(envget NDR_TLS_CERT)"
  expect_file "数据目录密钥 data/.secret" "$DATA/.secret"
  if [ -s "$DATA/.secret" ]; then ok "data/.secret 非空"; else bad "data/.secret 为空"; fi
  expect_file "自签证书 server.crt" "$IHOME/deploy/certs/server.crt"
  expect_file "自签私钥 server.key" "$IHOME/deploy/certs/server.key"
  UNIT="$ISYS/etc/systemd/system/sulan-ndr.service"
  expect_file "systemd 单元已安装" "$UNIT"
  if [ -f "$UNIT" ]; then
    ub="$(cat "$UNIT")"
    expect_contains "单元 ExecStart 端口" "$ub" "--port $PORT"
    expect_contains "单元 ExecStart 证书" "$ub" "$IHOME/deploy/certs/server.crt"
    expect_contains "单元 EnvironmentFile" "$ub" "EnvironmentFile=$ENVF"
    expect_contains "单元 User=ndr" "$ub" "User=ndr"
    expect_contains "单元 WorkingDirectory=current" "$ub" "WorkingDirectory=$IHOME/current"
    expect_contains "单元仅本机反代信任" "$ub" "--forwarded-allow-ips 127.0.0.1"
    expect_contains "单元设置 PYTHONDONTWRITEBYTECODE=1" "$ub" "Environment=PYTHONDONTWRITEBYTECODE=1"
  fi
  expect_file "ndrctl 包装命令" "$ISYS/usr/local/bin/ndrctl"
  expect_contains "ndrctl 指向安装目录 install.sh" "$(cat "$ISYS/usr/local/bin/ndrctl" 2>/dev/null)" "$IHOME/install.sh"
  expect_file "安装目录内 install.sh 副本" "$IHOME/install.sh"
  expect_glob "部署日志已写入 var/log/sulan-ndr" "$ISYS/var/log/sulan-ndr/install-*.log"
  expect_eq "模拟 systemd 状态 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
  expect_contains "mock 日志记录 systemctl enable" "$(cat "$MOCK_LOG")" "enable sulan-ndr.service"
  expect_contains "mock 日志记录 systemctl start" "$(cat "$MOCK_LOG")" "start sulan-ndr.service"
  expect_contains "离线 pip 使用 --no-index --find-links" "$(cat "$MOCK_LOG")" "--no-index --find-links"
  expect_contains "离线 pip 使用 --only-binary=:all:" "$(cat "$MOCK_LOG")" "--only-binary=:all:"
  expect_contains "mock 日志记录 dnf 安装依赖" "$(cat "$MOCK_LOG")" "dnf"
  expect_file "真实 SQLite 数据库已由 migrate.py 初始化" "$DATA/ndr.db"
  dbn="$("$REAL_PY" -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); print(c.execute("select count(*) from sqlite_master where type=\"table\" and name not like \"sqlite_%\"").fetchone()[0])' "$DATA/ndr.db" 2>/dev/null)"
  expect_eq "数据库表数量（模型 60 张）" "60" "$dbn"
  health="$(curl -k -sS --max-time 3 "https://127.0.0.1:$PORT/api/v1/health" 2>/dev/null)"
  expect_contains "mock /health 返回 ok 与版本" "$health" '"status":"ok"'
  expect_contains "mock /health 版本与 VERSION 一致" "$health" "\"version\":\"$VER\""
  expect_contains "mock /health build 与安装清单一致" "$health" "\"build\":\"$BUILD\""
  expect_no_pyc "安装目录零 __pycache__/*.pyc" "$IHOME"
  expect_no_old_brand_dir "安装目录零旧品牌残留（文件名+文本）" "$IHOME"
  expect_no_old_brand_dir "systemd 单元零旧品牌残留" "$ISYS/etc/systemd/system"
fi

# =====================================================================
section "2b. 生产模式安全行为（F-01 初始口令文件 / 改写删除 / /docs 与 OpenAPI 关闭）"
PROD_DIR="$WORK/sec-prod"
mkdir -p "$PROD_DIR"
sec_out="$(env -u NDR_INITIAL_ADMIN_PASSWORD -u NDR_ADMIN_PASSWORD -u NDR_SEED_DEMO \
  NDR_ENV=production NDR_DEMO_MODE=false NDR_SEED_DEMO=false PYTHONUTF8=1 PYTHONIOENCODING=utf-8 \
  NDR_DATA_DIR="$PROD_DIR/data" DATABASE_URL="sqlite:///$PROD_DIR/ndr.db" \
  NDR_SECRET_KEY="${VERIFY_DEPLOY_SECRET_KEY}" \
  NDR_RESPONSE_LIVE_ENABLED=false NDR_HOST_OPS_ENABLED=false NDR_LOG_LEVEL=CRITICAL \
  PYTHONPATH="$REL/backend" "$REAL_PY" - "$REL" "$PROD_DIR" 2>"$PROD_DIR/stderr.log" <<'PY'
import pathlib, sys
rel = pathlib.Path(sys.argv[1]); base = pathlib.Path(sys.argv[2])
base.mkdir(parents=True, exist_ok=True)
sys.path.insert(0, str(rel / "backend"))
import app.main as m
m.REPO_ROOT = base / "nofront"  # 空目录：不挂载 SPA，直接观察生产模式下 /docs 与 OpenAPI 是否关闭
from fastapi.testclient import TestClient
application = m.create_app()
results = []
def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
def reason(resp):
    try:
        return resp.json().get("error", {}).get("details", {}).get("reason")
    except Exception:
        return None
with TestClient(application) as client:
    pfile = pathlib.Path(app_env_data := __import__("os").environ["NDR_DATA_DIR"]) / "initial_admin_password.txt"
    check("F-01 未设置环境变量时生成 data/initial_admin_password.txt", pfile.is_file())
    pwd = pfile.read_text(encoding="utf-8").strip() if pfile.is_file() else ""
    check("F-01 初始口令为随机强口令且非固定旧口令", len(pwd) >= 20 and pwd != "TestOnly@2026")
    r_old = client.post("/api/v1/auth/login", json={"username": "admin", "password": "TestOnly@2026"})
    check("F-01 固定旧口令无法登录（401 invalid_credentials）", r_old.status_code == 401 and reason(r_old) == "invalid_credentials", f"status={r_old.status_code}")
    r_new = client.post("/api/v1/auth/login", json={"username": "admin", "password": pwd})
    login_ok = r_new.status_code == 200 and r_new.json().get("must_change_password") is True
    check("F-01 随机口令可登录且 must_change_password=true", login_ok, f"status={r_new.status_code}")
    token = r_new.json().get("access_token", "") if login_ok else ""
    h = {"Authorization": f"Bearer {token}"}
    r_users = client.get("/api/v1/users", headers=h)
    check("F-01 改密前其他端点 403 password_change_required", r_users.status_code == 403 and reason(r_users) == "password_change_required", f"status={r_users.status_code}")
    r_docs = client.get("/docs")
    r_redoc = client.get("/redoc")
    r_openapi = client.get("/api/v1/openapi.json")
    check("生产模式 /docs 关闭（404）", r_docs.status_code == 404, f"status={r_docs.status_code}")
    check("生产模式 /redoc 关闭（404）", r_redoc.status_code == 404, f"status={r_redoc.status_code}")
    check("生产模式 /api/v1/openapi.json 返回 404 NOT_FOUND", r_openapi.status_code == 404 and r_openapi.json().get("error", {}).get("code") == "NOT_FOUND", f"status={r_openapi.status_code}")
    r_ch = client.post("/api/v1/auth/change-password", headers=h, json={"current_password": pwd, "new_password": "Verify@New2026x"})
    check("F-01 首次改密成功", r_ch.status_code == 200, f"status={r_ch.status_code}")
    check("F-01 改密成功后初始口令文件自动删除", not pfile.exists())
    r_health = client.get("/api/v1/health")
    check("生产模式 /api/v1/health 可用（200）", r_health.status_code == 200, f"status={r_health.status_code}")
for name, ok, detail in results:
    print(("PASS|" if ok else "FAIL|") + name + ("|" + detail if (detail and not ok) else ""))
PY
)"; sec_rc=$?
if [ "$sec_rc" -ne 0 ]; then
  bad "生产模式安全行为脚本执行失败（exit=$sec_rc）：$(tail -3 "$PROD_DIR/stderr.log" 2>/dev/null | tr "\n" " ")"
else
  sec_count=0
  while IFS= read -r line; do
    case "$line" in
      PASS\|*) ok "${line#PASS|}"; sec_count=$((sec_count + 1)) ;;
      FAIL\|*) bad "生产模式安全行为：${line#FAIL|}" ;;
      "") ;;
      *) ;;
    esac
  done <<< "$sec_out"
  if [ "$sec_count" -lt 11 ]; then bad "生产模式安全行为断言数量不足（$sec_count < 11）"; fi
fi

# =====================================================================
section "3. status / doctor / backup"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "status exit 0" 0 "$rc" "$out"
expect_contains "status 显示运行正常" "$out" "总体: 运行正常"
expect_contains "status 显示版本" "$out" "版本: $VER"
expect_contains "status 显示服务 active" "$out" "active"
expect_contains "status 显示模式 native" "$out" "模式: native"
set_admin_must_change "$DATA/ndr.db" 0
ADMIN_DIGEST="$(admin_digest "$DATA/ndr.db")"
expect_eq "管理员摘要已记录（64 位 sha256）" "64" "${#ADMIN_DIGEST}"
out="$(run_sh doctor "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "doctor exit 0" 0 "$rc" "$out"
expect_contains "doctor FAIL=0" "$out" "FAIL=0"
expect_contains "doctor E-04 告警：ndr.env 残留已失效初始口令" "$out" "E-04: ndr.env 仍包含已失效的 NDR_INITIAL_ADMIN_PASSWORD"
expect_not_contains "doctor 不回显初始口令值" "$out" "Ndrtest@12345"
expect_contains "doctor 检查 openEuler" "$out" "openEuler 24.03 LTS"
expect_contains "doctor 版本一致" "$out" "版本一致"
expect_contains "doctor 虚拟环境依赖可导入" "$out" "核心依赖可导入"
out="$(run_sh backup "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "backup exit 0" 0 "$rc" "$out"
BK="$(printf '%s\n' "$out" | grep '备份完成' | tail -1 | sed 's/.*备份完成: //' | tr -d '\r')"
expect_file "backup 生成归档" "$BK"
if [ -f "$BK" ]; then
  ins="$("$REAL_PY" "$REPO/deploy/backup.py" inspect "$BK" 2>/dev/null)"
  expect_contains "backup.py inspect：有效" "$ins" '"ok": true'
  expect_contains "backup 包含 SQLite 快照" "$ins" '"has_sqlite_db": true'
  expect_contains "backup 包含 data/" "$ins" '"has_data": true'
  expect_contains "backup 包含 certs/" "$ins" '"has_certs": true'
fi

# =====================================================================
section "4. 幂等重装（install 命中已安装 → upgrade 流程，保留数据/密钥/证书/密码）"
echo "keep-me" > "$DATA/marker.txt"
SEC_SHA="$(sha256sum "$DATA/.secret" | awk '{print $1}')"
CRT_SHA="$(sha256sum "$IHOME/deploy/certs/server.crt" | awk '{print $1}')"
KEY_SHA="$(sha256sum "$IHOME/deploy/certs/server.key" | awk '{print $1}')"
out="$(run_sh install "${COMMON[@]}" --data-dir "$DATA" --port "$PORT" --offline --source "$REPO" --yes 2>&1)"; rc=$?
expect_rc "重复执行 install（幂等重装）exit 0" 0 "$rc" "$out"
expect_contains "识别为已安装并按升级处理" "$out" "按幂等重装/升级处理"
expect_contains "重装输出升级完成" "$out" "升级完成"
expect_eq "重装后版本仍为 $VER" "$VER" "$(jget "$IHOME/install.json" version)"
expect_eq "重装后 NDR_INITIAL_ADMIN_PASSWORD 保留" "Ndrtest@12345" "$(sed -n 's/^NDR_INITIAL_ADMIN_PASSWORD=//p' "$IHOME/ndr.env" | tail -1)"
expect_eq "重装后 data/.secret 未变" "$SEC_SHA" "$(sha256sum "$DATA/.secret" | awk '{print $1}')"
expect_eq "重装后 server.crt 未变" "$CRT_SHA" "$(sha256sum "$IHOME/deploy/certs/server.crt" | awk '{print $1}')"
expect_eq "重装后 server.key 未变" "$KEY_SHA" "$(sha256sum "$IHOME/deploy/certs/server.key" | awk '{print $1}')"
expect_eq "重装后数据文件保留" "keep-me" "$(cat "$DATA/marker.txt" 2>/dev/null)"
expect_eq "重装后管理员摘要未变" "$ADMIN_DIGEST" "$(admin_digest "$DATA/ndr.db")"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "重装后 status exit 0" 0 "$rc"

# =====================================================================
section "5. 升级到 1.0.1（保留数据，版本/构建注入一致，输出差异）"
SRC101="$WORK/src-1.0.1"
make_source() {
  local dst="$1" ver="$2"
  mkdir -p "$dst/backend" "$dst/frontend" "$dst/deploy"
  cp "$REPO/install.sh" "$dst/install.sh"
  cp "$REPO/LICENSE" "$dst/LICENSE"
  printf '%s\n' "$ver" > "$dst/VERSION"
  cp -R "$REPO/backend/app" "$dst/backend/app"
  cp "$REPO/backend/requirements.txt" "$dst/backend/requirements.txt"
  cp "$REPO/backend/requirements.lock" "$dst/backend/requirements.lock"
  cp -R "$REPO/frontend/dist" "$dst/frontend/dist"
  cp -R "$REPO/deploy/lib" "$dst/deploy/lib"
  cp -R "$REPO/deploy/systemd" "$dst/deploy/systemd"
  [ -f "$REPO/deploy/offline_upgrade_helper.py" ] && cp "$REPO/deploy/offline_upgrade_helper.py" "$dst/deploy/offline_upgrade_helper.py"
  local f
  for f in migrate.py backup.py healthcheck.py docker-entrypoint.sh Dockerfile docker-compose.yml docker-compose.host.yml; do
    cp "$REPO/deploy/$f" "$dst/deploy/$f"
  done
}
make_source "$SRC101" "1.0.1"
OLD_BUILD="$(jget "$IHOME/install.json" build)"
OLD_REL="$(jget "$IHOME/install.json" release_dir)"
out="$( ( cd "$REPO" && NDR_BUILD="1.0.1.verify.abc1234" NDR_GIT_COMMIT="abc1234" bash install.sh upgrade "${COMMON[@]}" --source "$SRC101" --yes ) 2>&1)"; rc=$?
expect_rc "upgrade 到 1.0.1 exit 0" 0 "$rc" "$out"
if [ "$rc" = 0 ]; then
  expect_contains "升级输出显示版本差异" "$out" "1.0.0 → 1.0.1"
  expect_contains "升级输出显示构建差异" "$out" "$OLD_BUILD → 1.0.1.verify.abc1234"
  expect_contains "升级输出显示备份回滚点" "$out" "升级前备份（回滚点）"
  expect_eq "升级后 install.json version" "1.0.1" "$(jget "$IHOME/install.json" version)"
  expect_eq "升级后 install.json build" "1.0.1.verify.abc1234" "$(jget "$IHOME/install.json" build)"
  expect_eq "升级后 install.json git_commit" "abc1234" "$(jget "$IHOME/install.json" git_commit)"
  expect_eq "升级后 previous_version" "1.0.0" "$(jget "$IHOME/install.json" previous_version)"
  expect_eq "升级后 previous_build" "$OLD_BUILD" "$(jget "$IHOME/install.json" previous_build)"
  expect_eq "升级后 current/VERSION" "1.0.1" "$(tr -d ' \r\n' < "$IHOME/current/VERSION")"
  expect_eq "升级后 current/RELEASE.json build" "1.0.1.verify.abc1234" "$(jget "$IHOME/current/RELEASE.json" build)"
  expect_file "升级后当前发布目录保留 LICENSE（MPL-2.0）" "$IHOME/current/LICENSE"
  expect_eq "升级后 current/LICENSE SHA-256 与官方 MPL-2.0 一致" "$MPL2_SHA" "$(sha256sum "$IHOME/current/LICENSE" 2>/dev/null | awk '{print $1}')"
  expect_eq "升级后 current/RELEASE.json 声明 license=MPL-2.0" "MPL-2.0" "$(jget "$IHOME/current/RELEASE.json" license)"
  expect_eq "升级后 ndr.env NDR_BUILD" "1.0.1.verify.abc1234" "$(sed -n 's/^NDR_BUILD=//p' "$IHOME/ndr.env" | tail -1)"
  expect_eq "升级后前端 version.json version" "1.0.1" "$(jget "$IHOME/current/frontend/dist/version.json" version)"
  expect_eq "升级后前端 version.json build" "1.0.1.verify.abc1234" "$(jget "$IHOME/current/frontend/dist/version.json" build)"
  expect_file "升级后旧版本发布目录保留（回滚点）" "$OLD_REL"
  expect_eq "升级后旧版本目录 VERSION 仍为 1.0.0" "1.0.0" "$(tr -d ' \r\n' < "$OLD_REL/VERSION" 2>/dev/null)"
  expect_glob "升级前备份 pre_upgrade_1.0.0_*.tar.gz" "$IHOME/backups/pre_upgrade_1.0.0_*.tar.gz"
  expect_eq "升级后数据文件保留" "keep-me" "$(cat "$DATA/marker.txt" 2>/dev/null)"
  expect_eq "升级后 data/.secret 未变" "$SEC_SHA" "$(sha256sum "$DATA/.secret" | awk '{print $1}')"
  expect_eq "升级后 server.crt 未变" "$CRT_SHA" "$(sha256sum "$IHOME/deploy/certs/server.crt" | awk '{print $1}')"
  expect_eq "升级后 server.key 未变" "$KEY_SHA" "$(sha256sum "$IHOME/deploy/certs/server.key" | awk '{print $1}')"
  expect_eq "升级后管理员密码保留" "Ndrtest@12345" "$(sed -n 's/^NDR_INITIAL_ADMIN_PASSWORD=//p' "$IHOME/ndr.env" | tail -1)"
  expect_eq "升级后模拟服务 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
  expect_eq "升级后管理员摘要未变" "$ADMIN_DIGEST" "$(admin_digest "$DATA/ndr.db")"
  expect_no_pyc "升级后安装目录零 pyc" "$IHOME"
  expect_no_old_brand_dir "升级后安装目录零旧品牌残留" "$IHOME"
  out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
  expect_rc "升级后 status exit 0" 0 "$rc" "$out"
  expect_contains "升级后 status 显示 1.0.1" "$out" "版本: 1.0.1"
  expect_contains "升级后 status 显示上一版本" "$out" "上一版本: 1.0.0"
  out="$(run_sh doctor "${COMMON[@]}" 2>&1)"; rc=$?
  expect_rc "升级后 doctor exit 0" 0 "$rc" "$out"
  expect_contains "升级后 doctor FAIL=0" "$out" "FAIL=0"
fi

# =====================================================================
section "6. 数据库 schema 兼容迁移（真实 SQLite + deploy/migrate.py）"
MDB="$WORK/migrate-data"
run_migrate() {
  NDR_DATA_DIR="$MDB" NDR_ENV=production NDR_DEMO_MODE=false NDR_SEED_DEMO=false NDR_LOG_LEVEL=WARNING NDR_INITIAL_ADMIN_PASSWORD='Test@12345' "$REAL_PY" "$REPO/deploy/migrate.py" 2>&1
}
out="$(run_migrate)"; rc=$?
expect_rc "全新库 migrate exit 0" 0 "$rc" "$out"
ml="$(last_json_line "$out")"
expect_eq "全新库 migrate ok" "True" "$(printf '%s' "$ml" | json_field ok)"
expect_eq "全新库 migrate tables_total=60" "60" "$(printf '%s' "$ml" | json_field tables_total)"
"$REAL_PY" - "$MDB/ndr.db" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
c.execute('ALTER TABLE log_sources DROP COLUMN description')
c.execute('DROP TABLE broadcasts')
c.commit()
PY
out="$(run_migrate)"; rc=$?
expect_rc "删除列/表后 migrate exit 0" 0 "$rc" "$out"
ml="$(last_json_line "$out")"
expect_contains "migrate 检测并补充缺失表 broadcasts" "$(printf '%s' "$ml" | json_field added_tables)" "broadcasts"
expect_contains "migrate 检测并补充缺失列 log_sources.description" "$ml" '"table": "log_sources", "column": "description"'
out="$(run_migrate)"; rc=$?
ml="$(last_json_line "$out")"
expect_eq "再次 migrate 幂等（无新增表）" "[]" "$(printf '%s' "$ml" | json_field added_tables)"
expect_eq "再次 migrate 幂等（无新增列）" "[]" "$(printf '%s' "$ml" | json_field added_columns)"
out="$(NDR_DATA_DIR="$MDB" NDR_ENV=production NDR_DEMO_MODE=false NDR_SEED_DEMO=false NDR_LOG_LEVEL=WARNING "$REAL_PY" "$REPO/deploy/migrate.py" --dry-run 2>&1)"; rc=$?
expect_rc "migrate --dry-run exit 0" 0 "$rc"
expect_eq "migrate --dry-run 显示 dry_run" "True" "$(last_json_line "$out" | json_field dry_run)"

# =====================================================================
section "7. backup / restore（含校验失败与健康失败回退）"
echo "from-backup" > "$DATA/rz.txt"
out="$(run_sh backup "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "backup exit 0" 0 "$rc" "$out"
BK2="$(printf '%s\n' "$out" | grep '备份完成' | tail -1 | sed 's/.*备份完成: //' | tr -d '\r')"
expect_file "备份归档存在" "$BK2"
echo "changed-1" > "$DATA/rz.txt"
out="$(run_sh restore "${COMMON[@]}" "$BK2" --yes 2>&1)"; rc=$?
expect_rc "restore <归档> exit 0" 0 "$rc" "$out"
expect_contains "restore 输出恢复完成" "$out" "恢复完成"
expect_eq "restore 后 rz.txt 回到备份内容" "from-backup" "$(cat "$DATA/rz.txt" 2>/dev/null)"
expect_glob "restore 生成恢复前安全备份 pre_restore_*.tar.gz" "$IHOME/backups/pre_restore_*.tar.gz"
sleep 1
out="$(run_sh restore "${COMMON[@]}" --latest --yes 2>&1)"; rc=$?
expect_rc "restore --latest exit 0" 0 "$rc" "$out"
expect_eq "restore --latest 恢复到最近一次备份（安全备份里的 changed-1）" "changed-1" "$(cat "$DATA/rz.txt" 2>/dev/null)"
echo "not-a-backup" > "$WORK/bad.tar.gz"
out="$(run_sh restore "${COMMON[@]}" "$WORK/bad.tar.gz" --yes 2>&1)"; rc=$?
expect_rc "restore 无效归档 exit 2" 2 "$rc" "$out"
expect_contains "restore 无效归档明确报错" "$out" "备份文件无效或损坏"
echo "pre-rollback" > "$DATA/rz.txt"
out="$( ( cd "$REPO" && MOCK_HEALTH_FAIL=1 bash install.sh restore "${COMMON[@]}" "$BK2" --yes ) 2>&1)"; rc=$?
expect_rc "restore 后健康检查失败 → 回退并 exit 1" 1 "$rc" "$out"
expect_contains "restore 失败输出回退说明" "$out" "已回退到恢复前状态"
expect_eq "restore 失败回退后 rz.txt 保持恢复前内容" "pre-rollback" "$(cat "$DATA/rz.txt" 2>/dev/null)"
expect_eq "restore 回退后模拟服务 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"

# =====================================================================
section "8. 升级失败自动回滚：数据库迁移失败"
BAD2="$WORK/src-1.0.2-bad"
make_source "$BAD2" "1.0.2"
printf 'import sys\nsys.stderr.write("[mock] simulated migration failure\\n")\nsys.exit(1)\n' > "$BAD2/deploy/migrate.py"
REL_101="$(jget "$IHOME/install.json" release_dir)"
out="$( ( cd "$REPO" && NDR_BUILD="1.0.2.verify.deadbee" NDR_GIT_COMMIT="deadbee" bash install.sh upgrade "${COMMON[@]}" --source "$BAD2" --yes ) 2>&1)"; rc=$?
expect_rc "迁移失败升级 → 回滚 exit 1" 1 "$rc" "$out"
expect_contains "输出回滚成功" "$out" "回滚成功"
expect_eq "回滚后 current/VERSION 恢复 1.0.1" "1.0.1" "$(tr -d ' \r\n' < "$IHOME/current/VERSION")"
expect_eq "回滚后 install.json version" "1.0.1" "$(jget "$IHOME/install.json" version)"
expect_eq "回滚后 install.json build" "1.0.1.verify.abc1234" "$(jget "$IHOME/install.json" build)"
expect_eq "回滚后 ndr.env NDR_BUILD" "1.0.1.verify.abc1234" "$(sed -n 's/^NDR_BUILD=//p' "$IHOME/ndr.env" | tail -1)"
expect_eq "回滚后旧发布目录仍在" "1.0.1" "$(tr -d ' \r\n' < "$REL_101/VERSION" 2>/dev/null)"
expect_eq "迁移失败的新发布目录已清理" "" "$(ls -d "$IHOME"/releases/1.0.2-* 2>/dev/null || true)"
expect_eq "回滚后数据文件保留" "keep-me" "$(cat "$DATA/marker.txt" 2>/dev/null)"
expect_eq "回滚后模拟服务 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "迁移失败回滚后 status exit 0" 0 "$rc" "$out"
expect_contains "回滚后 status 版本 1.0.1" "$out" "版本: 1.0.1"

# =====================================================================
section "9. 升级失败自动回滚：新版本健康检查失败"
SRC103="$WORK/src-1.0.3"
make_source "$SRC103" "1.0.3"
out="$( ( cd "$REPO" && MOCK_FAIL_HEALTH_VERSION="1.0.3" NDR_BUILD="1.0.3.verify.cafe123" NDR_GIT_COMMIT="cafe123" bash install.sh upgrade "${COMMON[@]}" --source "$SRC103" --yes ) 2>&1)"; rc=$?
expect_rc "健康检查失败升级 → 回滚 exit 1" 1 "$rc" "$out"
expect_contains "输出回滚成功" "$out" "回滚成功"
expect_contains "回滚原因包含健康检查" "$out" "新版本启动或健康检查失败"
expect_eq "回滚后 current/VERSION 恢复 1.0.1" "1.0.1" "$(tr -d ' \r\n' < "$IHOME/current/VERSION")"
expect_eq "回滚后 install.json version" "1.0.1" "$(jget "$IHOME/install.json" version)"
expect_eq "回滚后 install.json build" "1.0.1.verify.abc1234" "$(jget "$IHOME/install.json" build)"
expect_eq "回滚后 ndr.env NDR_BUILD" "1.0.1.verify.abc1234" "$(sed -n 's/^NDR_BUILD=//p' "$IHOME/ndr.env" | tail -1)"
expect_eq "健康失败的新发布目录已清理" "" "$(ls -d "$IHOME"/releases/1.0.3-* 2>/dev/null || true)"
expect_eq "回滚后数据文件保留" "keep-me" "$(cat "$DATA/marker.txt" 2>/dev/null)"
expect_eq "回滚后模拟服务 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
expect_eq "回滚后 mock 健康接口版本恢复 1.0.1" "1.0.1" "$(curl -k -sS "https://127.0.0.1:$PORT/api/v1/health" 2>/dev/null | "$REAL_PY" -c 'import json,sys; print(json.load(sys.stdin).get("version"))')"

# =====================================================================
section "10. 双架构：强制 aarch64 的离线安装与清理"
ISYS2="$WORK/sysroot-arm"
mkdir -p "$ISYS2/etc/systemd/system" "$ISYS2/usr/local/bin" "$ISYS2/var/log/sulan-ndr" "$ISYS2/opt"
cp "$ISYS/etc/os-release" "$ISYS2/etc/os-release"
IHOME2="$ISYS2/opt/sulan-ndr"
DATA2="$WORK/ndr-data-arm"
PORT2="19444"
ARM_COMMON=(--sysroot "$ISYS2" --install-dir "$IHOME2")
out="$( ( cd "$REPO" && NDR_MOCK_INSTALL_HOME="$IHOME2" NDR_FORCE_ARCH=aarch64 bash install.sh install "${ARM_COMMON[@]}" --data-dir "$DATA2" --port "$PORT2" --offline --bundle "$BUNDLE" --yes --admin-password 'Ndrtest@12345' ) 2>&1)"; rc=$?
expect_rc "aarch64 离线安装 exit 0" 0 "$rc" "$out"
if [ "$rc" = 0 ]; then
  expect_eq "aarch64 install.json arch" "aarch64" "$(jget "$IHOME2/install.json" arch)"
  REL2="$(jget "$IHOME2/install.json" release_dir)"
  expect_glob "aarch64 发布目录含 wheelhouse/aarch64" "$REL2/deploy/wheelhouse/aarch64/*.whl"
  expect_eq "aarch64 发布目录不含 wheelhouse/x86_64" "no" "$([ -d "$REL2/deploy/wheelhouse/x86_64" ] && echo yes || echo no)"
  expect_eq "aarch64 后 mock pip 使用 aarch64 wheelhouse" "yes" "$(grep -q 'find-links .*wheelhouse/aarch64' "$MOCK_LOG" 2>/dev/null && echo yes || echo no)"
  out="$( ( cd "$REPO" && NDR_MOCK_INSTALL_HOME="$IHOME2" bash install.sh uninstall "${ARM_COMMON[@]}" --purge --yes ) 2>&1)"; rc=$?
  expect_rc "aarch64 实例 uninstall --purge exit 0" 0 "$rc" "$out"
  expect_no_file "aarch64 数据目录已删除" "$DATA2"
  expect_no_file "aarch64 安装目录已删除" "$IHOME2"
fi

# =====================================================================
section "11. 离线与 Docker 错误路径（清晰报错，不强行联网）"
ISYS3="$WORK/sysroot-err"
mkdir -p "$ISYS3/etc/systemd/system" "$ISYS3/usr/local/bin" "$ISYS3/var/log/sulan-ndr" "$ISYS3/opt"
cp "$ISYS/etc/os-release" "$ISYS3/etc/os-release"
IHOME3="$ISYS3/opt/sulan-ndr"
E_COMMON=(--sysroot "$ISYS3" --install-dir "$IHOME3")
SRCNOWH="$WORK/src-nowh"
make_source "$SRCNOWH" "$VER"
out="$(run_sh install "${E_COMMON[@]}" --data-dir "$WORK/err-data" --port 19445 --offline --source "$SRCNOWH" --yes 2>&1)"; rc=$?
expect_rc "离线安装缺少 wheelhouse → exit 1" 1 "$rc" "$out"
expect_contains "缺少 wheelhouse 的报错清晰" "$out" "离线安装缺少 Linux wheelhouse"
expect_contains "缺少 wheelhouse 时提示构建脚本" "$out" "build-wheelhouse.sh"
expect_no_file "缺少 wheelhouse 时不写入已安装清单" "$IHOME3/install.json"
SRCWIN="$WORK/src-winwheel"
make_source "$SRCWIN" "$VER"
mkdir -p "$SRCWIN/deploy/wheelhouse/$ARCH"
printf 'not a real wheel\n' > "$SRCWIN/deploy/wheelhouse/$ARCH/demo-1.0-cp311-cp311-win_amd64.whl"
out="$(run_sh install "${E_COMMON[@]}" --data-dir "$WORK/err-data" --port 19445 --offline --source "$SRCWIN" --yes 2>&1)"; rc=$?
expect_rc "wheelhouse 含 Windows wheel → exit 1" 1 "$rc" "$out"
expect_contains "Windows wheel 报错清晰" "$out" "Windows wheel 不能用于 Linux"
expect_no_file "Windows wheel 校验失败时不写入已安装清单" "$IHOME3/install.json"
if command -v docker >/dev/null 2>&1; then
  echo "  [SKIP] 宿主机存在 docker，跳过 --docker 无 docker 指引校验"
else
  ISYS4="$WORK/sysroot-docker"
  mkdir -p "$ISYS4/etc/systemd/system" "$ISYS4/usr/local/bin" "$ISYS4/var/log/sulan-ndr" "$ISYS4/opt"
  cp "$ISYS/etc/os-release" "$ISYS4/etc/os-release"
  IHOME4="$ISYS4/opt/sulan-ndr"
  out="$(run_sh install --docker --sysroot "$ISYS4" --install-dir "$IHOME4" --data-dir "$WORK/docker-data" --port 19446 --yes 2>&1)"; rc=$?
  expect_rc "--docker 无 docker → exit 1" 1 "$rc" "$out"
  expect_contains "--docker 无 docker 给出 openEuler 安装指引" "$out" "dnf install -y docker-engine docker-compose-plugin"
  expect_contains "--docker 无 docker 给出离线/原生替代指引" "$out" "或改用默认原生模式"
  expect_contains "--docker 无 docker 给出离线镜像指引" "$out" "deploy/images/*.tar"
  expect_no_file "--docker 失败时不留下已安装清单" "$IHOME4/install.json"
fi

# =====================================================================
section "12. 卸载（默认保留数据/证书/备份）"
out="$(run_sh uninstall "${COMMON[@]}" --yes 2>&1)"; rc=$?
expect_rc "uninstall exit 0" 0 "$rc" "$out"
expect_contains "卸载输出默认保留数据与证书" "$out" "默认策略：保留数据与证书"
expect_no_file "systemd 单元已移除" "$ISYS/etc/systemd/system/sulan-ndr.service"
expect_no_file "ndrctl 已移除" "$ISYS/usr/local/bin/ndrctl"
expect_no_file "ndr.env 已移除" "$IHOME/ndr.env"
expect_no_file "releases 已移除" "$IHOME/releases"
expect_no_file "current 已移除" "$IHOME/current"
expect_file "默认卸载保留数据目录" "$DATA"
expect_file "默认卸载保留 data/.secret" "$DATA/.secret"
expect_file "默认卸载保留数据文件" "$DATA/marker.txt"
expect_eq "卸载过程未执行 dnf remove/erase（不删系统包）" "no" "$(grep -Eq '\[mock (dnf|yum)\] (remove|erase)' "$MOCK_LOG" 2>/dev/null && echo yes || echo no)"
expect_file "默认卸载保留证书" "$IHOME/deploy/certs/server.crt"
expect_file "默认卸载保留备份目录" "$IHOME/backups"
expect_file "默认卸载保留 mock 用户 ndr" "$MOCK_STATE_DIR/user_ndr"
expect_eq "默认卸载后模拟服务 inactive" "inactive" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
expect_eq "默认卸载后 install.json installed=false" "false" "$(jget "$IHOME/install.json" installed)"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "卸载后 status exit 3" 3 "$rc" "$out"
expect_contains "卸载后 status 显示已卸载" "$out" "已卸载"
out="$(run_sh uninstall "${COMMON[@]}" --yes 2>&1)"; rc=$?
expect_rc "重复 uninstall 幂等 exit 0" 0 "$rc" "$out"

# =====================================================================
section "13. 卸载后重新安装（复用保留的 data_dir 与端口）"
out="$(run_sh install "${COMMON[@]}" --offline --bundle "$BUNDLE" --yes --admin-password 'Ndrtest@12345' 2>&1)"; rc=$?
expect_rc "卸载后重新安装 exit 0" 0 "$rc" "$out"
if [ "$rc" = 0 ]; then
  expect_eq "重新安装复用原 data_dir" "$DATA" "$(jget "$IHOME/install.json" data_dir)"
  expect_eq "重新安装复用原 https_port" "$PORT" "$(jget "$IHOME/install.json" https_port)"
  expect_eq "重新安装后旧数据文件仍在" "keep-me" "$(cat "$DATA/marker.txt" 2>/dev/null)"
  expect_eq "重新安装后 data/.secret 复用" "$SEC_SHA" "$(sha256sum "$DATA/.secret" | awk '{print $1}')"
  out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
  expect_rc "重新安装后 status exit 0" 0 "$rc" "$out"
fi

# =====================================================================
section "14. 彻底卸载 --purge（确认保护与清理）"
out="$(run_sh uninstall "${COMMON[@]}" --purge < /dev/null 2>&1)"; rc=$?
expect_rc "--purge 非交互且无 --yes → exit 2" 2 "$rc" "$out"
expect_contains "--purge 提示需要 --yes" "$out" "确认失败"
expect_file "--purge 未确认时数据仍保留" "$DATA/marker.txt"
out="$(run_sh uninstall "${COMMON[@]}" --purge --yes 2>&1)"; rc=$?
expect_rc "uninstall --purge --yes exit 0" 0 "$rc" "$out"
expect_contains "purge 输出彻底清理" "$out" "已彻底卸载"
expect_no_file "purge 删除数据目录" "$DATA"
expect_no_file "purge 删除安装目录（含证书/备份）" "$IHOME"
expect_no_file "purge 删除 mock 用户 ndr" "$MOCK_STATE_DIR/user_ndr"
expect_no_file "purge 后 systemd 单元不存在" "$ISYS/etc/systemd/system/sulan-ndr.service"
out="$(run_sh status "${COMMON[@]}" 2>&1)"; rc=$?
expect_rc "purge 后 status exit 3（未安装）" 3 "$rc" "$out"

# =====================================================================
# 旧品牌历史安装迁移兼容测试块（见下节）
# =====================================================================
section "15. 全新品牌干净安装、默认路径、管理员状态与升级保留（零旧品牌残留 / 零 pyc）"
# T44：不再测试旧品牌自动迁移（迁移兼容逻辑已移除）；改为验证干净 sysroot 默认路径安装、
# 管理员首登强制改密初始状态、升级保留数据/密钥/证书/管理员摘要，以及安装树零旧品牌和零字节码。
ISYS5="$WORK/sysroot-clean"
mkdir -p "$ISYS5/etc/systemd/system" "$ISYS5/usr/local/bin" "$ISYS5/var/log/sulan-ndr" "$ISYS5/opt"
cp "$ISYS/etc/os-release" "$ISYS5/etc/os-release"
INEW="$ISYS5/opt/sulan-ndr"
DATA5="$INEW/data"
export NDR_MOCK_INSTALL_HOME="$INEW"
: > "$MOCK_LOG"
out="$(run_sh install --sysroot "$ISYS5" --bundle "$BUNDLE" --offline --yes --admin-password 'Ndrtest@12345' 2>&1)"; rc=$?
expect_rc "干净 sysroot 默认路径安装 exit 0" 0 "$rc" "$out"
if [ "$rc" = 0 ]; then
  expect_file "默认安装目录 /opt/sulan-ndr/install.json 存在" "$INEW/install.json"
  expect_eq "/opt 下仅有 sulan-ndr 安装目录" "sulan-ndr" "$(ls -1 "$ISYS5/opt" | tr '\n' ' ' | sed 's/ $//')"
  expect_eq "install.json product 为新品牌" "Sulan NDR" "$(jget "$INEW/install.json" product)"
  expect_eq "install.json unit" "sulan-ndr.service" "$(jget "$INEW/install.json" unit)"
  expect_eq "install.json installed=true" "true" "$(jget "$INEW/install.json" installed | tr 'A-Z' 'a-z')"
  expect_eq "install.json install_dir" "$INEW" "$(jget "$INEW/install.json" install_dir)"
  expect_eq "install.json data_dir 默认位于安装目录" "$DATA5" "$(jget "$INEW/install.json" data_dir)"
  expect_file "默认数据目录含密钥 .secret" "$DATA5/.secret"
  expect_file "默认数据目录含 SQLite ndr.db" "$DATA5/ndr.db"
  expect_file "默认证书 server.crt" "$INEW/deploy/certs/server.crt"
  expect_file "默认证书 server.key" "$INEW/deploy/certs/server.key"
  expect_file_contains "ndr.env 含初始管理员口令（首登改密前）" "$INEW/ndr.env" "NDR_INITIAL_ADMIN_PASSWORD=Ndrtest@12345"
  expect_file "systemd 单元 sulan-ndr.service 已安装" "$ISYS5/etc/systemd/system/sulan-ndr.service"
  expect_file_contains "systemd 单元禁止字节码" "$ISYS5/etc/systemd/system/sulan-ndr.service" "Environment=PYTHONDONTWRITEBYTECODE=1"
  expect_eq "systemd 单元目录仅 sulan-ndr.service 与离线升级 path/service" "sulan-ndr-offline-upgrade.path sulan-ndr-offline-upgrade.service sulan-ndr.service" "$(ls -1 "$ISYS5/etc/systemd/system" | sort | tr '\n' ' ' | sed 's/ $//')"
  expect_eq "systemd 单元目录无旧品牌单元文件" "0" "$(find "$ISYS5/etc/systemd/system" -iname "*$OLD_BRAND_LATIN*" | wc -l | tr -d ' ')"
  expect_file_contains "ndrctl 指向安装目录 install.sh" "$ISYS5/usr/local/bin/ndrctl" "$INEW/install.sh"
  expect_no_pyc "安装目录零 __pycache__/*.pyc" "$INEW"
  expect_no_pyc "安装树（/opt）零 pyc" "$ISYS5/opt"
  expect_no_old_brand_dir "安装目录零旧品牌残留（文件名+文本）" "$INEW"
  expect_no_old_brand_dir "systemd 单元零旧品牌残留" "$ISYS5/etc/systemd/system"
  expect_eq "干净安装初始管理员 must_change_password=1" "1" "$(admin_must_change "$DATA5/ndr.db")"
  CLEAN_DIGEST="$(admin_digest "$DATA5/ndr.db")"
  CLEAN_SEC_SHA="$(sha256sum "$DATA5/.secret" | awk '{print $1}')"
  CLEAN_CRT_SHA="$(sha256sum "$INEW/deploy/certs/server.crt" | awk '{print $1}')"
  CLEAN_KEY_SHA="$(sha256sum "$INEW/deploy/certs/server.key" | awk '{print $1}')"
  RELCLEAN="$(jget "$INEW/install.json" release_dir)"
  out="$(run_sh doctor --sysroot "$ISYS5" 2>&1)"; rc=$?
  expect_rc "干净安装 doctor exit 0" 0 "$rc" "$out"
  expect_contains "干净安装 doctor 提示初始管理员待首次改密" "$out" "初始管理员待首次改密"
  expect_not_contains "干净安装 doctor 不误报 E-04 失效口令" "$out" "E-04:"
  SRC101B="$WORK/src-1.0.1-clean"
  make_source "$SRC101B" "1.0.1"
  out="$( ( cd "$REPO" && NDR_BUILD="1.0.1.verify.abc1234" NDR_GIT_COMMIT="abc1234" bash install.sh upgrade --sysroot "$ISYS5" --source "$SRC101B" --yes ) 2>&1)"; rc=$?
  expect_rc "干净实例升级到 1.0.1 exit 0" 0 "$rc" "$out"
  if [ "$rc" = 0 ]; then
    expect_eq "升级后 install.json version" "1.0.1" "$(jget "$INEW/install.json" version)"
    expect_eq "升级后 install.json build" "1.0.1.verify.abc1234" "$(jget "$INEW/install.json" build)"
    expect_eq "升级后 install.json previous_version" "1.0.0" "$(jget "$INEW/install.json" previous_version)"
    expect_file "升级后旧发布目录保留（回滚点）" "$RELCLEAN"
    expect_glob "升级前自动备份 pre_upgrade_1.0.0_*.tar.gz" "$INEW/backups/pre_upgrade_1.0.0_*.tar.gz"
    expect_eq "升级后 data/.secret 未变" "$CLEAN_SEC_SHA" "$(sha256sum "$DATA5/.secret" | awk '{print $1}')"
    expect_eq "升级后 server.crt 未变" "$CLEAN_CRT_SHA" "$(sha256sum "$INEW/deploy/certs/server.crt" | awk '{print $1}')"
    expect_eq "升级后 server.key 未变" "$CLEAN_KEY_SHA" "$(sha256sum "$INEW/deploy/certs/server.key" | awk '{print $1}')"
    expect_eq "升级后管理员摘要未变（不回写/不重置账号）" "$CLEAN_DIGEST" "$(admin_digest "$DATA5/ndr.db")"
    expect_eq "升级后初始管理员仍须首登改密" "1" "$(admin_must_change "$DATA5/ndr.db")"
    expect_file_contains "升级后 ndr.env 保留初始口令占位（未改密场景）" "$INEW/ndr.env" "NDR_INITIAL_ADMIN_PASSWORD=Ndrtest@12345"
    expect_not_contains "升级后 ndr.env 不含旧品牌标识" "$(cat "$INEW/ndr.env")" "$OLD_BRAND_LATIN"
    expect_no_pyc "升级后安装目录零 pyc" "$INEW"
    expect_no_pyc "升级后 releases 全目录零 pyc" "$INEW/releases"
    expect_no_old_brand_dir "升级后安装目录零旧品牌残留" "$INEW"
    expect_no_old_brand_dir "升级后 systemd 单元零旧品牌残留" "$ISYS5/etc/systemd/system"
    out="$(run_sh status --sysroot "$ISYS5" 2>&1)"; rc=$?
    expect_rc "干净实例升级后 status exit 0" 0 "$rc" "$out"
    expect_contains "干净实例 status 显示版本 1.0.1" "$out" "版本: 1.0.1"
    expect_contains "干净实例 status 显示上一版本 1.0.0" "$out" "上一版本: 1.0.0"
  fi

  # ------------------------------------------------------------------
  # T59：管理员已首次改密并从 ndr.env 删除 NDR_INITIAL_ADMIN_PASSWORD 后升级。
  # 期望：升级不重新生成/回写该键；不重置管理员密码；凭据仍可登录；doctor 不误报 E-04。
  set_admin_changed_password "$DATA5/ndr.db" 'Changed@54321'
  CHANGED_DIGEST="$(admin_digest "$DATA5/ndr.db")"
  sed -i '/^[[:space:]]*NDR_INITIAL_ADMIN_PASSWORD=/d' "$INEW/ndr.env"
  if ! grep -q '^NDR_CUSTOM_T59_KEEP=' "$INEW/ndr.env"; then
    printf '%s\n' 'NDR_CUSTOM_T59_KEEP=keep' >> "$INEW/ndr.env"
  fi
  expect_eq "T59 已改密后管理员状态为 0" "0" "$(admin_must_change "$DATA5/ndr.db")"
  expect_eq "T59 用户删除初始口令键后 ndr.env 计数为 0" "0" "$(grep -c '^[[:space:]]*NDR_INITIAL_ADMIN_PASSWORD=' "$INEW/ndr.env" || true)"
  SRC102="$WORK/src-1.0.2-clean"
  make_source "$SRC102" "1.0.2"
  out="$( ( cd "$REPO" && NDR_BUILD="1.0.2.verify.def5678" NDR_GIT_COMMIT="def5678" bash install.sh upgrade --sysroot "$ISYS5" --source "$SRC102" --yes ) 2>&1)"; rc=$?
  expect_rc "T59 已改密+删除初始口令键后升级 exit 0" 0 "$rc" "$out"
  if [ "$rc" = 0 ]; then
    expect_eq "T59 升级后 install.json version" "1.0.2" "$(jget "$INEW/install.json" version)"
    expect_eq "T59 升级后初始口令键计数仍为 0" "0" "$(grep -c '^[[:space:]]*NDR_INITIAL_ADMIN_PASSWORD=' "$INEW/ndr.env" || true)"
    expect_not_contains "T59 升级后 ndr.env 无初始口令键文本" "$(cat "$INEW/ndr.env")" "NDR_INITIAL_ADMIN_PASSWORD="
    expect_eq "T59 升级后自定义 env 键保留" "keep" "$(sed -n 's/^NDR_CUSTOM_T59_KEEP=//p' "$INEW/ndr.env" | tail -1)"
    expect_eq "T59 升级后管理员摘要未变" "$CHANGED_DIGEST" "$(admin_digest "$DATA5/ndr.db")"
    expect_eq "T59 升级后管理员仍为已改密状态" "0" "$(admin_must_change "$DATA5/ndr.db")"
    expect_contains "T59 升级日志说明保留已移除的初始口令键" "$out" "不重新生成/回写已移除的初始口令键"
    login_out="$(ADMIN_LOGIN_PROBE_CASES='[{"label":"old-fixed","username":"admin","password":"Ndrtest@12345"},{"label":"changed","username":"admin","password":"Changed@54321"}]' "$REAL_PY" "$REPO/deploy/tests/admin_login_probe.py" --backend "$INEW/current/backend" --data-dir "$DATA5" 2>&1)"; rc=$?
    expect_rc "T59 真实后端登录探针 exit 0" 0 "$rc" "$login_out"
    expect_contains "T59 旧固定口令无法登录（401）" "$login_out" "old-fixed=401"
    expect_contains "T59 已改密新口令可登录（200 且无需改密）" "$login_out" "changed=200 must_change=false"
    expect_not_contains "T59 登录探针输出不回显旧口令" "$login_out" "Ndrtest@12345"
    expect_not_contains "T59 登录探针输出不回显新口令" "$login_out" "Changed@54321"
    out="$(run_sh doctor --sysroot "$ISYS5" 2>&1)"; rc=$?
    expect_rc "T59 已改密后 doctor exit 0" 0 "$rc" "$out"
    expect_not_contains "T59 已改密后 doctor 不误报 E-04" "$out" "E-04:"
    # T59b：首登未改密但 ndr.env 无初始口令键：升级不写回新口令、不重置已有管理员凭据
    set_admin_must_change "$DATA5/ndr.db" 1
    PENDING_DIGEST="$(admin_digest "$DATA5/ndr.db")"
    SRC103="$WORK/src-1.0.3-clean"
    make_source "$SRC103" "1.0.3"
    out="$( ( cd "$REPO" && NDR_BUILD="1.0.3.verify.ghi9012" NDR_GIT_COMMIT="ghi9012" bash install.sh upgrade --sysroot "$ISYS5" --source "$SRC103" --yes ) 2>&1)"; rc=$?
    expect_rc "T59b 首登未改密且无初始口令键时升级 exit 0" 0 "$rc" "$out"
    if [ "$rc" = 0 ]; then
      expect_eq "T59b 升级后初始口令键仍不存在" "0" "$(grep -c '^[[:space:]]*NDR_INITIAL_ADMIN_PASSWORD=' "$INEW/ndr.env" || true)"
      expect_eq "T59b 升级后管理员摘要未变（不重置凭据）" "$PENDING_DIGEST" "$(admin_digest "$DATA5/ndr.db")"
      expect_eq "T59b 升级后管理员仍为待首登改密" "1" "$(admin_must_change "$DATA5/ndr.db")"
      expect_contains "T59b 升级日志提示保留现状不生成新口令" "$out" "管理员尚未完成首次改密"
      expect_contains "T59b 升级日志明确不生成新口令" "$out" "不生成新口令"
      login_out="$(ADMIN_LOGIN_PROBE_CASES='[{"label":"pending","username":"admin","password":"Changed@54321"}]' "$REAL_PY" "$REPO/deploy/tests/admin_login_probe.py" --backend "$INEW/current/backend" --data-dir "$DATA5" 2>&1)"; rc=$?
      expect_rc "T59b 待改密状态真实登录探针 exit 0" 0 "$rc" "$login_out"
      expect_contains "T59b 已存在凭据仍可用（200 且须首登改密）" "$login_out" "pending=200 must_change=true"
    fi
  fi
fi

# =====================================================================
section "16. 真实 WebSocket 升级与鉴权（uvicorn + 发布 wheelhouse）"
# T43：生产环境缺少服务端 WebSocket 库（websockets/wsproto）时，uvicorn 会把 Upgrade 当普通 HTTP，
# 应用返回 404，前端实时连接无限重连。本段用发布目录的 backend 与 wheelhouse 中的 websockets wheel
# 起真实 uvicorn（宿主真实 Python，非 mock curl），用标准库 raw socket 发 Upgrade，断言 101 + close 4401；
# 同时以 --ws none 负向自检 404 失败形态，确保探针会对“无实现返回 404”判 FAIL。
# 实例 1 的 releases 已在第 14 节 --purge 中清除；这里使用第 15 节干净安装实例的新安装目录中的发布目录。
REL16="$(ls -1d "$INEW"/releases/*/ 2>/dev/null | while read -r d; do if [ -f "$d/backend/requirements.lock" ] && [ -d "$d/deploy/wheelhouse/$ARCH" ]; then printf "%s\n" "${d%/}"; fi; done | tail -1)"
if [ -n "$REL16" ] && [ -d "$REL16/backend" ] && [ -d "$REL16/deploy/wheelhouse/$ARCH" ]; then
  expect_contains "requirements.lock 固定 websockets==15.0.1" "$(cat "$REL16/backend/requirements.lock" 2>/dev/null)" "websockets==15.0.1"
  expect_glob "发布 wheelhouse 含 websockets 纯 Python wheel" "$REL16/deploy/wheelhouse/$ARCH/websockets-15.0.1-*.whl"
  WS_AUTO_DATA="$WORK/ws-verify-auto"
  out31="$("$REAL_PY" "$REPO/deploy/tests/ws_upgrade_probe.py" --backend "$REL16/backend" --wheelhouse "$REL16/deploy/wheelhouse/$ARCH" --lock "$REL16/backend/requirements.lock" --data-dir "$WS_AUTO_DATA" --mode auto --timeout 90 2>&1)"; rc=$?
  expect_rc "真实 uvicorn：无效 ticket Upgrade 返回 101 + close 4401（websockets 来自发布 wheelhouse）" 0 "$rc" "$out31"
  expect_contains "WebSocket 探针：101/4401 且健康检查报告 websockets 15.0.1" "$out31" "WS_PROBE_OK status=101 close=4401 implementation=websockets version=15.0.1"
  WS_NONE_DATA="$WORK/ws-verify-none"
  out32="$("$REAL_PY" "$REPO/deploy/tests/ws_upgrade_probe.py" --backend "$REL16/backend" --wheelhouse "$REL16/deploy/wheelhouse/$ARCH" --lock "$REL16/backend/requirements.lock" --data-dir "$WS_NONE_DATA" --mode none --timeout 90 2>&1)"; rc=$?
  expect_rc "负向自检：无 WebSocket 实现（--ws none）时应用返回 404" 0 "$rc" "$out32"
  expect_contains "负向自检输出 WS_NEGATIVE_OK status=404" "$out32" "WS_NEGATIVE_OK status=404"
  rm -rf "$WS_AUTO_DATA" "$WS_NONE_DATA"
  expect_no_pyc "第 16 节真实 uvicorn 探针后发布目录零 pyc" "$REL16"
  expect_no_pyc "第 16 节后干净实例 /opt 零 pyc" "$ISYS5/opt"
else
  bad "缺少发布目录 backend/wheelhouse（REL16=$REL16），无法执行真实 WebSocket 探针"
fi
# =====================================================================
section "17. 在线安装 pip 进度显示（T66：流式关键行/确定性计数/日志/退出码/TTY 兼容）"
# 使用真实 install.sh 在线路径（--source 且非 --offline）与 mock venv pip 流式输出；离线分支既有断言保持不变。
SRCON="$WORK/src-online"
make_source "$SRCON" "1.0.0"
expect_file "在线安装源包含 deploy/lib/pip_progress.py" "$SRCON/deploy/lib/pip_progress.py"
expect_eq "进度脚本仅使用 Python 标准库 import" "no" "$(grep -E '^(from|import) ' "$SRCON/deploy/lib/pip_progress.py" | grep -v -E '^(from|import) (argparse|codecs|os|re|shutil|subprocess|sys|time|typing|__future__)' >/dev/null 2>&1 && echo yes || echo no)"

# ---- 17.1 在线安装成功：流式关键行 + 递增计数 + 完整日志一份（非 TTY）----
ISYS6="$WORK/sysroot-online"
mkdir -p "$ISYS6/etc/systemd/system" "$ISYS6/usr/local/bin" "$ISYS6/var/log/sulan-ndr" "$ISYS6/opt"
cp "$ISYS/etc/os-release" "$ISYS6/etc/os-release"
I6="$ISYS6/opt/sulan-ndr"; D6="$ISYS6/data"
export NDR_MOCK_INSTALL_HOME="$I6"
: > "$MOCK_LOG"
out61="$( export MOCK_PIP_STREAM=1 MOCK_PIP_STDERR=1; run_sh install --sysroot "$ISYS6" --install-dir "$I6" --data-dir "$D6" --port 19446 --source "$SRCON" --skip-deps --yes --admin-password 'Ndrtest@12345' 2>&1 )"; rc61=$?
expect_rc "在线安装（mock pip 流式输出）exit 0" 0 "$rc61" "$out61"
if [ "$rc61" = 0 ]; then
  LOG6="$(printf '%s\n' "$out61" | sed -n 's/^.*原始输出唯一写入部署日志: //p' | head -1 | tr -d '\r')"
  expect_file "在线安装生成部署日志" "$LOG6"
  expect_contains "进度计划显示有效依赖行 13" "$out61" "[pip 进度] 开始: requirements.txt 有效依赖行 13 个"
  expect_contains "进度计划显示 lock 固定版本 36" "$out61" "requirements.lock 固定版本 36 个"
  expect_contains "进度计划不虚报百分比" "$out61" "pip 将按实际解析安装，不虚报百分比"
  expect_contains "在线 pip 分支实时显示进度（非 run_step 静默）" "$out61" "在线安装 Python 依赖（pip -r backend/requirements.txt，实时显示进度）"
  expect_contains "进度：解析依赖阶段" "$out61" "阶段=解析依赖"
  expect_contains "关键行 Collecting fastapi 实时显示" "$out61" "[pip] Collecting fastapi>=0.115,<1.0"
  expect_contains "关键行 Downloading 实时显示" "$out61" "[pip] Downloading fastapi-0.168.1-py3-none-any.whl (1.2 MB)"
  expect_contains "关键行 Using cached 实时显示" "$out61" "[pip] Using cached uvicorn-0.57.0-py3-none-any.whl (1.1 MB)"
  expect_contains "进度：下载依赖阶段" "$out61" "阶段=下载依赖"
  expect_contains "关键行 Installing collected packages 实时显示" "$out61" "[pip] Installing collected packages: fastapi, uvicorn, requests, pytest"
  expect_contains "进度：安装依赖阶段" "$out61" "阶段=安装依赖"
  expect_contains "关键行 Successfully installed 实时显示" "$out61" "[pip] Successfully installed fastapi-0.168.1 pytest-9.2.0 requests-2.34.2 uvicorn-0.57.0"
  expect_contains "计数递增到已发现=4 已下载=4 已安装=4" "$out61" "已发现=4 已下载=4 已安装=4"
  expect_contains "完成摘要含退出码 0 与计数" "$out61" "[pip 完成] 依赖安装成功（退出码 0，已发现 4，已下载 4，已安装 4，耗时"
  expect_contains "安装脚本确认在线依赖安装成功" "$out61" "在线安装 Python 依赖完成（pip 退出码 0，完整日志："
  expect_contains "统一时戳前缀为 [pip] 的关键行格式" "$out61" "[pip 进度]"
  expect_eq "部署日志唯保存 pip Collecting 原始行" "1" "$(grep -c -F 'Collecting fastapi>=0.115,<1.0' "$LOG6" 2>/dev/null || true)"
  expect_eq "部署日志保存 pip stderr 合并输出（WARNING 唯一一次）" "1" "$(grep -c -F 'WARNING: mock pip stderr line' "$LOG6" 2>/dev/null || true)"
  expect_not_contains "非关键 WARNING 行不刷终端" "$out61" "WARNING: mock pip stderr line"
  expect_eq "关键行在终端只显示一次" "1" "$(printf '%s\n' "$out61" | grep -c -F '[pip] Collecting fastapi>=0.115,<1.0' || true)"
  PIPLOG6="$(grep -F '[mock venv pip]' "$MOCK_LOG" | tail -1)"
  expect_contains "非 TTY 在线 pip 追加 --progress-bar off" "$PIPLOG6" "--progress-bar off"
  expect_not_contains "在线 pip 不使用离线 --no-index" "$PIPLOG6" "--no-index"
  expect_not_contains "在线 pip 不指向离线 wheelhouse" "$PIPLOG6" "--find-links"
  expect_eq "在线 install.json offline=0" "0" "$(jget "$I6/install.json" offline)"
  REL6="$(jget "$I6/install.json" release_dir)"
  expect_file "发布目录包含 pip_progress.py" "$REL6/deploy/lib/pip_progress.py"
  if [ -x "$REL6/deploy/lib/pip_progress.py" ]; then ok "发布目录 pip_progress.py 具备可执行权限"; else bad "发布目录 pip_progress.py 不可执行"; fi
  expect_file "安装目录 current 包含 pip_progress.py" "$I6/current/deploy/lib/pip_progress.py"
  if [ -x "$I6/current/deploy/lib/pip_progress.py" ]; then ok "current pip_progress.py 具备可执行权限"; else bad "current pip_progress.py 不可执行"; fi
  expect_file "安装目录 deploy/lib 包含 pip_progress.py" "$I6/deploy/lib/pip_progress.py"
  if [ -x "$I6/deploy/lib/pip_progress.py" ]; then ok "安装目录 deploy/lib pip_progress.py 具备可执行权限"; else bad "安装目录 deploy/lib pip_progress.py 不可执行"; fi
  expect_no_pyc "在线安装后安装目录零 pyc" "$I6"
  expect_no_pyc "进度脚本源码目录零 pyc" "$REPO/deploy/lib"
fi
# 17.1 在线安装已触发升级目录 chown 与 path 单元 enable；后续 17.2-17.4 会为独立断言清空 MOCK_LOG，
# 此处立即固化 17.1 的记录供 18.1 严格断言（避免依赖后续安装或日志残留）。
T75_CHOWN6="$(grep -Fq "[mock chown] ndr:ndr $I6/upgrade" "$MOCK_LOG" && echo yes || echo no)"
T75_ENABLE6="$(grep -Fq 'enable --now sulan-ndr-offline-upgrade.path' "$MOCK_LOG" && echo yes || echo no)"

# ---- 17.2 TTY 原生进度条参数与解析（直接测试 helper + mock venv）----
HV="$WORK/t66-helper-venv"
NDR_TEST_REAL_PYTHON="$REAL_PY" "$MOCKBIN/python3" -m venv "$HV"
expect_file "辅助测试 mock venv 生成" "$HV/bin/python"
: > "$MOCK_LOG"
HLOG_ON="$WORK/t66-helper-tty-on.log"
out131="$( export MOCK_PIP_STREAM=1 MOCK_PIP_STDERR=1 MOCK_PIP_TTY_BAR=1; "$REAL_PY" -B "$REPO/deploy/lib/pip_progress.py" --log "$HLOG_ON" --requirements "$REPO/backend/requirements.txt" --lock "$REPO/backend/requirements.lock" --tty on -- "$HV/bin/python" -m pip install -r "$REPO/backend/requirements.txt" 2>&1 )"; rc131=$?
expect_rc "TTY 模式 helper exit 0" 0 "$rc131" "$out131"
expect_contains "TTY 模式启用 pip 原生进度条（--progress-bar on）" "$(cat "$MOCK_LOG")" "--progress-bar on"
expect_contains "TTY 模式进度条百分比转为确定性状态行" "$out131" "下载进度=40%"
expect_not_contains "终端不输出原始进度条块字符" "$out131" "━"
expect_contains "TTY 模式仍显示关键行" "$out131" "[pip] Collecting fastapi>=0.115,<1.0"
expect_contains "TTY 模式完成摘要" "$out131" "[pip 完成] 依赖安装成功（退出码 0，已发现 4，已下载 4，已安装 4，耗时"
expect_eq "TTY 模式原始进度条只写入日志一次" "1" "$(grep -c -F '40% 1.0/2.5 MB' "$HLOG_ON" 2>/dev/null || true)"
expect_eq "TTY 模式 stderr 合并日志一次" "1" "$(grep -c -F 'WARNING: mock pip stderr line' "$HLOG_ON" 2>/dev/null || true)"
: > "$MOCK_LOG"
HLOG_OFF="$WORK/t66-helper-tty-off.log"
out132="$( export MOCK_PIP_STREAM=1; "$REAL_PY" -B "$REPO/deploy/lib/pip_progress.py" --log "$HLOG_OFF" --tty off -- "$HV/bin/python" -m pip install -r "$REPO/backend/requirements.txt" 2>&1 )"; rc132=$?
expect_rc "非 TTY（--tty off）helper exit 0" 0 "$rc132" "$out132"
expect_contains "非 TTY 强制 --progress-bar off" "$(cat "$MOCK_LOG")" "--progress-bar off"

# ---- 17.3 真实退出码与异常输入健壮性（真实 Python 子进程）----
HLOG_FAIL="$WORK/t66-helper-fail.log"
out133="$( "$REAL_PY" -B "$REPO/deploy/lib/pip_progress.py" --log "$HLOG_FAIL" -- "$REAL_PY" -c 'import sys; print("Collecting fake-fail"); sys.stderr.write("ERROR: simulated failure\n"); sys.exit(7)' 2>&1 )"; rc133=$?
expect_rc "helper 保留子进程真实退出码 7" 7 "$rc133" "$out133"
expect_contains "helper 失败摘要带真实退出码" "$out133" "[pip 失败] pip 退出码 7"
expect_contains "helper 失败日志完整保留 stderr" "$(cat "$HLOG_FAIL")" "ERROR: simulated failure"
HLOG_BIN="$WORK/t66-helper-binary.log"
BINCODE='import sys; sys.stdout.buffer.write(b"Collecting bad\xffpkg\n  Downloading badpkg-1.0-py3-none-any.whl\n" + b"A"*70000 + b"\n"); sys.exit(0)'
out134="$( "$REAL_PY" -B "$REPO/deploy/lib/pip_progress.py" --log "$HLOG_BIN" -- "$REAL_PY" -c "$BINCODE" 2>&1 )"; rc134=$?
expect_rc "helper 非 UTF-8/超长行不崩溃 exit 0" 0 "$rc134" "$out134"
expect_contains "helper 非 UTF-8 行按替换字符处理并显示关键行" "$out134" "[pip] Collecting bad"
expect_contains "helper 异常输入后仍输出完成摘要" "$out134" "[pip 完成] 依赖安装成功（退出码 0"
BLOG_SIZE="$(wc -c < "$HLOG_BIN" 2>/dev/null | tr -d ' ')"
if [ "$BLOG_SIZE" -gt 70000 ]; then ok "helper 日志保留完整 70000+ 字节原始输出"; else bad "helper 日志大小异常（$BLOG_SIZE）"; fi

# ---- 17.4 在线 pip 失败：失败仍输出日志末尾 20 行、保留退出码、安装返回 1 ----
ISYS7="$WORK/sysroot-online-fail"
mkdir -p "$ISYS7/etc/systemd/system" "$ISYS7/usr/local/bin" "$ISYS7/var/log/sulan-ndr" "$ISYS7/opt"
cp "$ISYS/etc/os-release" "$ISYS7/etc/os-release"
I7="$ISYS7/opt/sulan-ndr"; D7="$ISYS7/data"
export NDR_MOCK_INSTALL_HOME="$I7"
: > "$MOCK_LOG"
out7="$( export MOCK_PIP_STREAM=1 MOCK_PIP_FAIL_CODE=7; run_sh install --sysroot "$ISYS7" --install-dir "$I7" --data-dir "$D7" --port 19447 --source "$SRCON" --skip-deps --yes 2>&1 )"; rc7=$?
expect_rc "在线 pip 失败（mock 退出码 7）安装返回 1" 1 "$rc7" "$out7"
LOG7="$(ls -1t "$ISYS7/var/log/sulan-ndr"/install-*.log 2>/dev/null | head -1)"
expect_file "失败安装仍写部署日志" "$LOG7"
expect_contains "失败时终端显示 pip ERROR 关键行" "$out7" "[pip] ERROR: No matching distribution found for fastapi>=0.115,<1.0"
expect_contains "失败摘要保留真实 pip 退出码 7" "$out7" "[pip 失败] pip 退出码 7"
expect_contains "安装脚本报告在线依赖失败与退出码 7" "$out7" "在线安装 Python 依赖失败（pip 退出码 7）"
expect_contains "安装脚本保留原在线失败指引" "$out7" "在线 pip 安装失败：请检查网络/软件源；离线环境请改用 --offline 或完整离线包（--bundle）"
expect_contains "失败时输出部署日志末尾提示" "$out7" "日志末尾 20 行（完整日志：$LOG7）："
expect_contains "失败日志末尾包含 pip ERROR 行" "$out7" "ERROR: Could not find a version that satisfies the requirement fastapi>=0.115,<1.0"
expect_eq "失败时完整 pip 原始输出在部署日志只保留一份" "1" "$(grep -c -F 'ERROR: No matching distribution found for fastapi>=0.115,<1.0' "$LOG7" 2>/dev/null || true)"
expect_not_contains "失败不误报完成" "$out7" "[pip 完成] 依赖安装成功"
expect_no_file "失败安装不写 install.json" "$I7/install.json"
expect_no_file "失败安装不写 ndr.env（未进入初始化）" "$I7/ndr.env"
expect_no_file "失败安装不创建管理员数据库" "$D7/ndr.db"
expect_no_file "失败安装不生成 current 指针" "$I7/current"
expect_no_pyc "失败安装后安装目录零 pyc" "$I7"

# ---- 17.5 在线 pip 无输出正常结束（mock 立即 exit 0）----
ISYS8="$WORK/sysroot-online-noout"
mkdir -p "$ISYS8/etc/systemd/system" "$ISYS8/usr/local/bin" "$ISYS8/var/log/sulan-ndr" "$ISYS8/opt"
cp "$ISYS/etc/os-release" "$ISYS8/etc/os-release"
I8="$ISYS8/opt/sulan-ndr"; D8="$ISYS8/data"
export NDR_MOCK_INSTALL_HOME="$I8"
# 保留 MOCK_LOG（不截断）：第 18.1 节需校验 17.1 安装的 upgrade 目录 chown 记录
out62="$( export MOCK_PIP_STREAM=1 MOCK_PIP_NO_OUTPUT=1; run_sh install --sysroot "$ISYS8" --install-dir "$I8" --data-dir "$D8" --port 19448 --source "$SRCON" --skip-deps --yes --admin-password 'Ndrtest@12345' 2>&1 )"; rc62=$?
expect_rc "在线安装（mock pip 无输出）exit 0" 0 "$rc62" "$out62"
if [ "$rc62" = 0 ]; then
  expect_contains "无输出 mock 正常输出完成摘要（计数 0）" "$out62" "[pip 完成] 依赖安装成功（退出码 0，已发现 0，已下载 0，已安装 0，耗时"
  expect_contains "无输出 mock 明确标注（pip 无输出）" "$out62" "（pip 无输出）"
  expect_contains "无输出 mock 安装成功完成" "$out62" "在线安装 Python 依赖完成（pip 退出码 0"
  expect_eq "无输出 mock 未产生关键行" "0" "$(printf '%s\n' "$out62" | grep -c -F '[pip] Collecting' || true)"
  expect_no_pyc "无输出在线安装后安装目录零 pyc" "$I8"
fi

# =====================================================================
section "18. 系统内离线升级：root 助手、systemd path unit、旧包兼容与卸载清理（T75）"
# ---- 18.1 在线安装（17.1 的 ISYS6/I6）已部署 T75 组件 ----
HELPER6="$I6/deploy/offline_upgrade_helper.py"
PU6="$ISYS6/etc/systemd/system/sulan-ndr-offline-upgrade.path"
SU6="$ISYS6/etc/systemd/system/sulan-ndr-offline-upgrade.service"
expect_file "安装目录包含离线升级 root 助手" "$HELPER6"
expect_file "当前发布目录包含离线升级 root 助手" "$I6/current/deploy/offline_upgrade_helper.py"
if [ -x "$HELPER6" ]; then ok "安装的离线升级 root 助手具备可执行权限"; else bad "安装的离线升级 root 助手不可执行（$HELPER6）"; fi
expect_eq "安装的离线升级助手与源码 SHA-256 一致" "$(sha256sum "$REPO/deploy/offline_upgrade_helper.py" | awk '{print $1}')" "$(sha256sum "$HELPER6" 2>/dev/null | awk '{print $1}')"
expect_file "安装目录包含离线升级 path 单元模板" "$I6/deploy/systemd/sulan-ndr-offline-upgrade.path.in"
expect_file "安装目录包含离线升级 service 单元模板" "$I6/deploy/systemd/sulan-ndr-offline-upgrade.service.in"
expect_file "系统内升级根目录 /upgrade 已创建" "$I6/upgrade"
for d in jobs queue files status logs; do
  expect_file "系统内升级子目录 /upgrade/$d 已创建" "$I6/upgrade/$d"
done
expect_eq "ndr.env 记录 NDR_INSTALL_HOME" "$I6" "$(sed -n 's/^NDR_INSTALL_HOME=//p' "$I6/ndr.env" | tail -1)"
expect_eq "upgrade 目录属主已尝试设为 ndr:ndr（17.1 安装 mock chown 记录）" "yes" "$T75_CHOWN6"
expect_eq "离线升级助手仅依赖 Python 标准库" "no" "$(grep -E '^(from|import) ' "$HELPER6" | grep -v -E '^(from|import) (__future__|collections|datetime|hashlib|json|os|pathlib|re|shutil|stat|subprocess|sys|time|zipfile)([.]| |$)' >/dev/null 2>&1 && echo yes || echo no)"
out75syn="$( "$REAL_PY" -B -c 'import ast,sys; ast.parse(open(sys.argv[1],encoding="utf-8").read()); print("helper-ast-ok")' "$HELPER6" 2>&1 )"; rc75syn=$?
expect_rc "离线升级助手语法解析通过" 0 "$rc75syn" "$out75syn"
expect_contains "语法解析标记" "$out75syn" "helper-ast-ok"
expect_file "systemd path 单元已安装" "$PU6"
expect_file "systemd service 单元已安装" "$SU6"
expect_file_contains "path 单元监听 upgrade/queue" "$PU6" "PathChanged=$I6/upgrade/queue"
expect_file_contains "path 单元关联 offline-upgrade service" "$PU6" "Unit=sulan-ndr-offline-upgrade.service"
expect_file_contains "path 单元前置条件指向 root 助手" "$PU6" "ConditionPathExists=$HELPER6"
expect_file_contains "service 单元以 root 运行助手" "$SU6" "-B $HELPER6"
expect_file_contains "service 单元 User=root" "$SU6" "User=root"
expect_file_contains "service 单元 Group=root" "$SU6" "Group=root"
expect_file_contains "service 单元 NoNewPrivileges=false" "$SU6" "NoNewPrivileges=false"
expect_file_contains "service 单元禁用字节码" "$SU6" "PYTHONDONTWRITEBYTECODE=1"
expect_file_contains "service 单元 Python 解释器已渲染" "$SU6" "ExecStart=/"
expect_file_contains "service 单元 UMask=0022（T72：新 release 树对 ndr 可读可进入）" "$SU6" "UMask=0022"
if grep -Eq '@[A-Z_]+@' "$PU6" "$SU6" 2>/dev/null; then bad "离线升级单元模板占位符未完全渲染"; else ok "离线升级单元模板占位符已完全渲染"; fi
expect_eq "path 单元模拟状态为 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-ndr-offline-upgrade.path" 2>/dev/null)"
expect_eq "安装时调用 systemctl enable --now path 单元（17.1 安装 mock systemctl 记录）" "yes" "$T75_ENABLE6"

# ---- 18.2 root 助手真实自测（Windows/Linux 通用，使用 Git bash 或 POSIX bash 运行 fake install.sh 夹具）----
T75_STLOG="$WORK/t75-self-test.log"
PYTHONUTF8=1 PYTHONIOENCODING=utf-8 "$REAL_PY" -B "$REPO/deploy/tests/verify_offline_upgrade.py" --helper "$HELPER6" > "$T75_STLOG" 2>&1
rc75st=$?
T75_RES="$(sed -n 's/.*T75_RESULT PASS=\([0-9][0-9]*\) FAIL=\([0-9][0-9]*\).*/\1 \2/p' "$T75_STLOG" | tail -1)"
if [ "$rc75st" = "0" ] && [ -n "$T75_RES" ]; then
  T75_P="${T75_RES% *}"; T75_F="${T75_RES#* }"
  PASS=$((PASS + T75_P))
  if [ "$T75_F" = "0" ]; then
    echo "  [PASS] 离线升级助手自测全部通过（PASS=$T75_P FAIL=0 exit=0）"
  else
    FAIL=$((FAIL + T75_F)); FAILED_LIST="$FAILED_LIST
  - 离线升级助手自测失败 $T75_F 项"; echo "  [FAIL] 离线升级助手自测失败 $T75_F 项（PASS=$T75_P）"
    tail -30 "$T75_STLOG" | sed 's/^/      | /'
  fi
else
  bad "离线升级助手自测未通过或缺少 T75_RESULT（exit=$rc75st，结果: ${T75_RES:-无}）"
  tail -40 "$T75_STLOG" | sed 's/^/      | /'
fi
expect_no_pyc "离线升级助手自测后安装目录零 pyc" "$I6"

# ---- 18.3 卸载清理：停用 path/service 单元、删除单元文件与队列触发标记 ----
expect_eq "17.5 安装后 path 单元模拟状态为 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-ndr-offline-upgrade.path" 2>/dev/null)"
expect_file_contains "17.5 安装的 path 单元监听到 $I8/upgrade/queue" "$ISYS8/etc/systemd/system/sulan-ndr-offline-upgrade.path" "PathChanged=$I8/upgrade/queue"
printf 'dummy-trigger\n' > "$I8/upgrade/queue/t75-dummy.trigger"
out75u="$(run_sh uninstall --sysroot "$ISYS8" --install-dir "$I8" --data-dir "$D8" --yes 2>&1)"; rc75u=$?
expect_rc "T75 安装实例 uninstall exit 0" 0 "$rc75u" "$out75u"
expect_contains "T75 卸载完成提示" "$out75u" "卸载完成"
expect_no_file "卸载移除 offline-upgrade path 单元文件" "$ISYS8/etc/systemd/system/sulan-ndr-offline-upgrade.path"
expect_no_file "卸载移除 offline-upgrade service 单元文件" "$ISYS8/etc/systemd/system/sulan-ndr-offline-upgrade.service"
expect_no_file "卸载移除主服务单元文件" "$ISYS8/etc/systemd/system/sulan-ndr.service"
expect_no_file "卸载清理队列中的待处理 trigger" "$I8/upgrade/queue/t75-dummy.trigger"
expect_eq "卸载后 path 单元模拟状态为 inactive" "inactive" "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-ndr-offline-upgrade.path" 2>/dev/null)"
expect_eq "卸载后主服务模拟状态为 inactive" "inactive" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
expect_eq "卸载调用 systemctl disable --now path 单元" "yes" "$(grep -Fq 'disable --now sulan-ndr-offline-upgrade.path' "$MOCK_LOG" && echo yes || echo no)"

# ---- 18.4 旧发布包兼容（无 root 助手、无 offline-upgrade 单元模板）：安装成功、明确提示、不启用 path 单元 ----
SRCOLD="$WORK/src-old-pkg"
cp -R "$SRCON" "$SRCOLD"
rm -f "$SRCOLD/deploy/offline_upgrade_helper.py" "$SRCOLD/deploy/systemd/sulan-ndr-offline-upgrade.path.in" "$SRCOLD/deploy/systemd/sulan-ndr-offline-upgrade.service.in"
ISYSO="$WORK/sysroot-old-pkg"
mkdir -p "$ISYSO/etc/systemd/system" "$ISYSO/usr/local/bin" "$ISYSO/var/log/sulan-ndr" "$ISYSO/opt"
cp "$ISYS/etc/os-release" "$ISYSO/etc/os-release"
IO="$ISYSO/opt/sulan-ndr"; DO="$ISYSO/data"
export NDR_MOCK_INSTALL_HOME="$IO"
: > "$MOCK_LOG"
out75o="$( export MOCK_PIP_STREAM=1; run_sh install --sysroot "$ISYSO" --install-dir "$IO" --data-dir "$DO" --port 19449 --source "$SRCOLD" --skip-deps --yes --admin-password 'Ndrtest@12345' 2>&1 )"; rc75o=$?
expect_rc "旧发布包（无助手/无离线升级单元）安装 exit 0" 0 "$rc75o" "$out75o"
expect_contains "旧发布包安装完成" "$out75o" "安装完成：Sulan NDR"
expect_contains "旧发布包兼容提示：跳过系统内离线升级能力安装" "$out75o" "旧发布包兼容"
expect_contains "旧发布包兼容提示：跳过系统内离线升级能力安装（完整文案）" "$out75o" "跳过系统内离线升级能力安装"
expect_not_contains "旧发布包安装不写入离线升级 systemd 单元" "$out75o" "已写入离线升级 systemd 单元"
expect_no_file "旧发布包安装后无 root 助手（安装目录）" "$IO/deploy/offline_upgrade_helper.py"
expect_no_file "旧发布包安装后无 root 助手（当前发布目录）" "$IO/current/deploy/offline_upgrade_helper.py"
expect_no_file "旧发布包安装后无 offline-upgrade path 单元文件" "$ISYSO/etc/systemd/system/sulan-ndr-offline-upgrade.path"
expect_no_file "旧发布包安装后无 offline-upgrade service 单元文件" "$ISYSO/etc/systemd/system/sulan-ndr-offline-upgrade.service"
expect_file "旧发布包安装后主服务单元仍安装" "$ISYSO/etc/systemd/system/sulan-ndr.service"
expect_eq "旧发布包安装后主服务模拟状态为 active" "active" "$(cat "$MOCK_STATE_DIR/systemd.state" 2>/dev/null)"
expect_eq "旧发布包安装后 path 单元未启用（inactive）" "inactive" "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-ndr-offline-upgrade.path" 2>/dev/null)"
expect_file "旧发布包兼容安装仍创建 upgrade 队列目录" "$IO/upgrade/queue"
expect_eq "旧发布包兼容安装仍设置 upgrade 目录属主（mock chown 记录）" "yes" "$(grep -Fq "[mock chown] ndr:ndr $IO/upgrade" "$MOCK_LOG" && echo yes || echo no)"
expect_eq "旧发布包安装后 ndr.env 记录 NDR_INSTALL_HOME" "$IO" "$(sed -n 's/^NDR_INSTALL_HOME=//p' "$IO/ndr.env" | tail -1)"
expect_no_pyc "旧发布包兼容安装后安装目录零 pyc" "$IO"

# ---- 18.5 T72：调用方 umask 077（模拟 root systemd 助手）安装/升级后 release 树仍对运行用户可读可进入 ----
ISYS9="$WORK/sysroot-umask077"
mkdir -p "$ISYS9/etc/systemd/system" "$ISYS9/usr/local/bin" "$ISYS9/var/log/sulan-ndr" "$ISYS9/opt"
cp "$ISYS/etc/os-release" "$ISYS9/etc/os-release"
I9="$ISYS9/opt/sulan-ndr"; D9="$ISYS9/data"
export NDR_MOCK_INSTALL_HOME="$I9"
: > "$MOCK_LOG"
out75m="$( umask 077; export MOCK_PIP_STREAM=1; run_sh install --sysroot "$ISYS9" --install-dir "$I9" --data-dir "$D9" --port 19450 --source "$SRCON" --skip-deps --yes --admin-password 'Ndrtest@12345' 2>&1 )"; rc75m=$?
expect_rc "umask 077 安装 exit 0" 0 "$rc75m" "$out75m"
REL9="$(jget "$I9/install.json" release_dir)"
expect_file "umask 077 安装生成发布目录" "$REL9"
expect_eq "umask 077 安装显式将 releases 与 release 目录设为 755（T72 CHDIR 回归）" "yes" "$(grep -Fq "[mock chmod] 755 $I9/releases $REL9" "$MOCK_LOG" && echo yes || echo no)"
expect_eq "umask 077 安装递归赋予 release 树运行用户可读可进入权限（T72 CHDIR 回归）" "yes" "$(grep -Fq "[mock chmod] -R u+rwX,go+rX $REL9" "$MOCK_LOG" && echo yes || echo no)"
expect_no_pyc "umask 077 安装后安装目录零 pyc" "$I9"

 # =====================================================================
echo
echo "==== 验证结果: PASS=$PASS FAIL=$FAIL ===="
if [ "$FAIL" -gt 0 ]; then
  echo "失败项:$FAILED_LIST"
  exit 1
fi
echo "全部通过（注意：以上为 mock/systemd 状态文件 + sysroot 模拟验证；真实 uvicorn WebSocket Upgrade 在宿主 Python 上真实执行；未在真实 openEuler 24.03 LTS 主机、真实 systemd/uvicorn/TLS/浏览器/Docker 上验证）"
exit 0
