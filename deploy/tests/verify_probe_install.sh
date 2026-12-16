#!/usr/bin/env bash
# T52 probe standalone installer verification (mock systemd/sysroot + local HTTPS mock center).
# Runs entirely offline; never contacts a real center; never prints enrollment token values.
set -u
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
MOCK_BIN="$REPO_ROOT/deploy/tests/mockbin"
CENTER_SCRIPT="$REPO_ROOT/deploy/tests/mock_probe_center.py"
KEEP_WORK="${T52_KEEP_WORK:-0}"
PASS=0
FAIL=0
FAILED_LIST=""
pass() { PASS=$((PASS + 1)); printf "[PASS] %s\n" "$1"; }
fail() { FAIL=$((FAIL + 1)); FAILED_LIST="${FAILED_LIST}\n  - $1"; printf "[FAIL] %s\n" "$1"; }
expect_rc_zero() { if [ "$2" = "0" ]; then pass "$1"; else fail "$1 (rc=$2)"; fi; }
expect_rc_nonzero() { if [ "$2" != "0" ]; then pass "$1"; else fail "$1 (expected non-zero rc)"; fi; }
expect_contains() { if grep -Fq -- "$3" "$2" 2>/dev/null; then pass "$1"; else fail "$1 (missing pattern in file)"; fi; }
expect_not_contains() { if grep -Fq -- "$3" "$2" 2>/dev/null; then fail "$1 (unexpected pattern found)"; else pass "$1"; fi; }
expect_file() { if [ -f "$2" ]; then pass "$1"; else fail "$1 (missing file)"; fi; }
expect_dir() { if [ -d "$2" ]; then pass "$1"; else fail "$1 (missing directory)"; fi; }
expect_no_file() { if [ -e "$2" ]; then fail "$1 (file should not exist)"; else pass "$1"; fi; }
expect_no_dir() { if [ -d "$2" ]; then fail "$1 (dir should not exist)"; else pass "$1"; fi; }
expect_count_zero() { if [ "$2" = "0" ]; then pass "$1"; else fail "$1 (count=$2)"; fi; }
count_pyc() { find "$1" \( -name "*.pyc" -o -name "__pycache__" \) 2>/dev/null | wc -l | tr -d " "; }
winp() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf "%s" "$1"; fi; }

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/t52-probe-test.XXXXXX")" || exit 1
CENTER_PID=""
cleanup() {
  if [ -n "$CENTER_PID" ]; then kill "$CENTER_PID" >/dev/null 2>&1 || true; wait "$CENTER_PID" 2>/dev/null || true; fi
  if [ "$KEEP_WORK" = "1" ]; then printf "[INFO] kept work dir: %s\n" "$WORK_DIR"; else rm -rf "$WORK_DIR"; fi
}
trap cleanup EXIT

# --- host prerequisites (no network) ---
if [ -n "${NDR_TEST_REAL_PYTHON:-}" ]; then REAL_PY="$NDR_TEST_REAL_PYTHON";
elif [ -x /c/Python314/python.exe ]; then REAL_PY=/c/Python314/python.exe;
else REAL_PY="$(command -v python3 || command -v python || true)"; fi
if [ -z "$REAL_PY" ] || ! "$REAL_PY" -B -c "import fastapi, httpx, pydantic, sqlalchemy" >/dev/null 2>&1; then
  echo "missing host python with fastapi/httpx/pydantic/sqlalchemy (set NDR_TEST_REAL_PYTHON)" >&2; exit 1
fi
ARCH="$(uname -m 2>/dev/null || echo unknown)"
case "$ARCH" in x86_64|amd64) ARCH="x86_64" ;; aarch64|arm64) ARCH="aarch64" ;; *) echo "unsupported arch: $ARCH" >&2; exit 1 ;; esac
OSSL="$(command -v openssl || true)"
if [ -z "$OSSL" ]; then for p in /ucrt64/bin/openssl /mingw64/bin/openssl /usr/bin/openssl; do if [ -x "$p" ]; then OSSL="$p"; break; fi; done; fi
[ -n "$OSSL" ] || { echo "openssl not found" >&2; exit 1; }

# --- package ---
PKG_SRC="${PROBE_TEST_PACKAGE:-}"
if [ -z "$PKG_SRC" ]; then
  echo "[INFO] building probe package (arch=$ARCH)..."
  if (cd "$REPO_ROOT" && bash scripts/build-probe-release.sh --arch "$ARCH" --out "$WORK_DIR/dist") >"$WORK_DIR/build.log" 2>&1; then pass "probe package build (scripts/build-probe-release.sh)"; else fail "probe package build"; fi
  PKG_SRC="$(ls "$WORK_DIR"/dist/sulan-probe-*-linux-"$ARCH".zip 2>/dev/null | head -1)"
fi
if [ ! -f "$PKG_SRC" ]; then echo "probe package not found" >&2; exit 1; fi
mkdir -p "$WORK_DIR/pkg"
if "$REAL_PY" -B "$REPO_ROOT/scripts/release_zip.py" extract "$PKG_SRC" "$WORK_DIR/pkg" >/dev/null 2>&1; then pass "probe package extracts (ZIP)"; else fail "probe package extract"; fi
PKG_DIR="$(find "$WORK_DIR/pkg" -maxdepth 1 -mindepth 1 -type d | head -1)"
INSTALLER="$PKG_DIR/install-probe.sh"
expect_file "package contains install-probe.sh" "$INSTALLER"
expect_file "package contains RELEASE.json" "$PKG_DIR/RELEASE.json"
expect_file "package contains VERSION" "$PKG_DIR/VERSION"
expect_file "package contains backend/probe/__main__.py" "$PKG_DIR/backend/probe/__main__.py"
expect_file "package contains backend/app tree" "$PKG_DIR/backend/app/core/db.py"
expect_file "package contains deploy/probe/probe_entry.py" "$PKG_DIR/deploy/probe/probe_entry.py"
expect_file "package contains deploy/probe/run_probe.sh" "$PKG_DIR/deploy/probe/run_probe.sh"
expect_file "package contains deploy/probe/sulan-probe.service.in" "$PKG_DIR/deploy/probe/sulan-probe.service.in"
expect_file "package contains requirements.lock" "$PKG_DIR/backend/requirements.lock"
expect_file "package contains backend/requirements.txt" "$PKG_DIR/backend/requirements.txt"
expect_dir "package contains wheelhouse/$ARCH" "$PKG_DIR/wheelhouse/$ARCH"
expect_contains "RELEASE.json is probe package" "$PKG_DIR/RELEASE.json" '"product": "Sulan NDR Probe"'
expect_file "package contains LICENSE (MPL-2.0)" "$PKG_DIR/LICENSE"
MPL2_SHA="fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85"
if [ -f "$PKG_DIR/LICENSE" ]; then
  LIC_SHA="$(sha256sum "$PKG_DIR/LICENSE" | awk '{print $1}')"
  if [ "$LIC_SHA" = "$MPL2_SHA" ]; then pass "package LICENSE sha256 matches official MPL-2.0 text"; else fail "package LICENSE sha256 mismatch ($LIC_SHA)"; fi
  LIC_BYTES="$(wc -c < "$PKG_DIR/LICENSE" | tr -d ' ')"
  if [ "$LIC_BYTES" = "16726" ]; then pass "package LICENSE has 16726 bytes"; else fail "package LICENSE size mismatch ($LIC_BYTES)"; fi
  LIC_LINES="$(wc -l < "$PKG_DIR/LICENSE" | tr -d ' ')"
  if [ "$LIC_LINES" = "373" ]; then pass "package LICENSE has 373 lines"; else fail "package LICENSE line count mismatch ($LIC_LINES)"; fi
  for clause in "Mozilla Public License Version 2.0" "1. Definitions" "2. License Grants and Conditions" "3. Responsibilities" "4. Inability to Comply Due to Statute or Regulation" "5. Termination" "8. Litigation" "9. Miscellaneous" "10. Versions of the License" "Exhibit A - Source Code Form License Notice" 'Exhibit B - "Incompatible With Secondary Licenses" Notice'; do
    expect_contains "package LICENSE complete: $clause" "$PKG_DIR/LICENSE" "$clause"
  done
else
  fail "package LICENSE missing; cannot verify MPL-2.0 completeness"
fi
expect_contains "RELEASE.json declares license MPL-2.0" "$PKG_DIR/RELEASE.json" '"license": "MPL-2.0"'
  expect_contains "RELEASE.json declares edition release" "$PKG_DIR/RELEASE.json" '"edition": "release"'
  expect_no_dir "package excludes backend/app/seeds" "$PKG_DIR/backend/app/seeds"
  expect_no_file "package excludes demo_pcap.py" "$PKG_DIR/backend/app/domains/capture/demo_pcap.py"
PKG_PYC="$(count_pyc "$PKG_DIR")"
expect_count_zero "package has zero pyc/__pycache__" "$PKG_PYC"
OLD_BRAND="$(printf "%s" "tian""jian")"
if grep -RIl -- "$OLD_BRAND" "$PKG_DIR" >"$WORK_DIR/oldbrand.txt" 2>/dev/null; then fail "package has legacy brand hits"; else pass "package has zero legacy brand hits"; fi
WHEELS="$(find "$PKG_DIR/wheelhouse/$ARCH" -maxdepth 1 -name "*.whl" | wc -l | tr -d " ")"
if [ "$WHEELS" -ge 30 ]; then pass "package wheelhouse has $WHEELS wheels"; else fail "package wheelhouse too few wheels ($WHEELS)"; fi

# --- mock center (real HTTPS + real TLS verification through probe_entry) ---
export PYTHONDONTWRITEBYTECODE=1
CERT_DIR="$WORK_DIR/certs"; mkdir -p "$CERT_DIR"
CERT_FILE="$CERT_DIR/center.crt"; KEY_FILE="$CERT_DIR/center.key"
MSYS2_ARG_CONV_EXCL="*" "$OSSL" req -x509 -newkey rsa:2048 -nodes -days 2 -keyout "$(winp "$KEY_FILE")" -out "$(winp "$CERT_FILE")" -subj "/CN=127.0.0.1" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" >"$WORK_DIR/openssl.out" 2>"$WORK_DIR/openssl.err"
if [ $? -eq 0 ] && [ -s "$CERT_FILE" ] && [ -s "$KEY_FILE" ]; then pass "mock center cert generated"; else fail "mock center cert generation"; fi
TOKEN="enrollmock$(date +%s)$$"
TOKEN_FILE="$WORK_DIR/enroll-token.txt"; printf "%s" "$TOKEN" >"$TOKEN_FILE"; chmod 600 "$TOKEN_FILE"
PORT_FILE="$WORK_DIR/center.port"
PROBE_MOCK_TOKEN="$TOKEN" PROBE_MOCK_LOG="$WORK_DIR/center.log" "$REAL_PY" -B "$CENTER_SCRIPT" --cert "$CERT_FILE" --key "$KEY_FILE" --port-file "$PORT_FILE" >"$WORK_DIR/center.out" 2>"$WORK_DIR/center.err" &
CENTER_PID=$!
for _ in $(seq 1 100); do [ -s "$PORT_FILE" ] && break; sleep 0.1; done
if [ -s "$PORT_FILE" ]; then pass "mock center started"; else fail "mock center start"; fi
CENTER="https://127.0.0.1:$(tr -d "\r\n" < "$PORT_FILE")"

MOCK_STATE_DIR="$WORK_DIR/mockstate"; mkdir -p "$MOCK_STATE_DIR"
MOCK_LOG="$WORK_DIR/mock.log"; : > "$MOCK_LOG"
ORIG_PATH="$PATH"
REAL_CHMOD="$(command -v chmod)"
CHMOD_LOG="$WORK_DIR/chmod.log"; : > "$CHMOD_LOG"
mkdir -p "$WORK_DIR/bin"
cat > "$WORK_DIR/bin/chmod" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$T52_CHMOD_LOG"
exec "$T52_REAL_CHMOD" "$@"
EOF
chmod 755 "$WORK_DIR/bin/chmod"
run_inst() {
  env PATH="$WORK_DIR/bin:$MOCK_BIN:$ORIG_PATH" MOCK_STATE_DIR="$MOCK_STATE_DIR" MOCK_LOG="$MOCK_LOG" NDR_TEST_REAL_PYTHON="$REAL_PY" PYTHONDONTWRITEBYTECODE=1 T52_CHMOD_LOG="$CHMOD_LOG" T52_REAL_CHMOD="$REAL_CHMOD" bash "$INSTALLER" "$@"
}
id_exists() { PATH="$MOCK_BIN:$PATH" MOCK_STATE_DIR="$MOCK_STATE_DIR" id -u "$1" >/dev/null 2>&1; }
assert_token_absent() {
  local label="$1"; shift
  local hits="" f
  for f in "$@"; do
    if [ -e "$f" ] && grep -RFq -- "$TOKEN" "$f" 2>/dev/null; then hits="$hits $f"; fi
  done
  if [ -z "$hits" ]; then pass "$label"; else fail "$label (token found in:$hits)"; fi
}

# --- help & argument validation ---
bash "$INSTALLER" --help >"$WORK_DIR/help.log" 2>&1; expect_rc_zero "--help exits 0" "$?"
expect_contains "--help lists install/status/uninstall" "$WORK_DIR/help.log" "uninstall"
expect_contains "--help documents --sysroot/--ca-cert" "$WORK_DIR/help.log" "--ca-cert"
expect_contains "--help documents --bundle" "$WORK_DIR/help.log" "--bundle"
bash "$INSTALLER" install --name p --sysroot "$WORK_DIR/no-such-sysroot" >"$WORK_DIR/bad1.log" 2>&1; rc_bad1=$?; expect_rc_nonzero "missing --center fails" "$rc_bad1"
bash "$INSTALLER" install --center "http://127.0.0.1:9443" --name p --token-file "$TOKEN_FILE" --sysroot "$WORK_DIR" >"$WORK_DIR/bad2.log" 2>&1; rc_bad2=$?; expect_rc_nonzero "non-https center rejected" "$rc_bad2"
bash "$INSTALLER" install --center "https://127.0.0.1:9443/path" --name p --token-file "$TOKEN_FILE" --sysroot "$WORK_DIR" >"$WORK_DIR/bad3.log" 2>&1; rc_bad3=$?; expect_rc_nonzero "center URL with path rejected" "$rc_bad3"
bash "$INSTALLER" install --center "$CENTER" --token "$TOKEN" --name p --sysroot "$WORK_DIR" >"$WORK_DIR/bad4.log" 2>&1; rc_bad4=$?; expect_rc_nonzero "--token on command line rejected" "$rc_bad4"
bash "$INSTALLER" install --center "$CENTER" --name p --sysroot "$WORK_DIR" >"$WORK_DIR/bad5.log" 2>&1; rc_bad5=$?; expect_rc_nonzero "first install without token fails" "$rc_bad5"
assert_token_absent "no token in validation outputs" "$WORK_DIR/bad1.log" "$WORK_DIR/bad2.log" "$WORK_DIR/bad3.log" "$WORK_DIR/bad4.log" "$WORK_DIR/bad5.log"

# --- standalone installer --bundle ZIP (dry-run; extracts ZIP itself) ---
STANDALONE="$WORK_DIR/install-probe-standalone.sh"; cp "$INSTALLER" "$STANDALONE"
SYS_BUNDLE="$WORK_DIR/sysroot-bundle"; mkdir -p "$SYS_BUNDLE"
env PATH="$WORK_DIR/bin:$MOCK_BIN:$ORIG_PATH" MOCK_STATE_DIR="$MOCK_STATE_DIR" MOCK_LOG="$MOCK_LOG" NDR_TEST_REAL_PYTHON="$REAL_PY" PYTHONDONTWRITEBYTECODE=1 T52_CHMOD_LOG="$CHMOD_LOG" T52_REAL_CHMOD="$REAL_CHMOD" \
  bash "$STANDALONE" install --bundle "$PKG_SRC" --center "$CENTER" --name probe-bundle --token-file "$TOKEN_FILE" --sysroot "$SYS_BUNDLE" --ca-cert "$CERT_FILE" --dry-run >"$WORK_DIR/bundle-dry.log" 2>&1; rc_bundle=$?
expect_rc_zero "standalone installer --bundle ZIP dry-run exits 0" "$rc_bundle"
expect_contains "bundle dry-run prints plan" "$WORK_DIR/bundle-dry.log" "dry-run"
expect_no_dir "bundle dry-run writes no install prefix" "$SYS_BUNDLE/opt/sulan-probe"
assert_token_absent "bundle dry-run contains no token" "$WORK_DIR/bundle-dry.log"

# --- instance A: --ca-cert + --token-file, dry-run, status, upgrade, uninstall (retain data) ---
SYS_A="$WORK_DIR/sysroot-a"; mkdir -p "$SYS_A"
DRY_A="$WORK_DIR/dry-a.log"
run_inst install --center "$CENTER" --token-file "$TOKEN_FILE" --name probe-a --group grp-a --interface eth0 --sysroot "$SYS_A" --ca-cert "$CERT_FILE" --dry-run >"$DRY_A" 2>&1; rc_dry=$?
expect_rc_zero "dry-run install exits 0" "$rc_dry"
expect_contains "dry-run prints plan" "$DRY_A" "dry-run"
expect_no_dir "dry-run writes no install prefix" "$SYS_A/opt/sulan-probe"
expect_no_file "dry-run writes no systemd unit" "$SYS_A/etc/systemd/system/sulan-probe.service"
if [ -s "$MOCK_LOG" ]; then fail "dry-run made no mock command calls"; else pass "dry-run made no mock command calls"; fi
if [ -s "$CHMOD_LOG" ]; then fail "dry-run made no chmod calls"; else pass "dry-run made no chmod calls"; fi

LOG_A="$WORK_DIR/install-a.log"
run_inst install --center "$CENTER" --token-file "$TOKEN_FILE" --name probe-a --group grp-a --interface eth0 --sysroot "$SYS_A" --ca-cert "$CERT_FILE" >"$LOG_A" 2>&1; rc_a=$?
expect_rc_zero "install A (--ca-cert + --token-file) exits 0" "$rc_a"
PFX_A="$SYS_A/opt/sulan-probe"; DATA_A="$SYS_A/var/lib/sulan-probe"; UNIT_A="$SYS_A/etc/systemd/system/sulan-probe.service"
  expect_file "A installed app probe_entry.py" "$PFX_A/app/deploy/probe/probe_entry.py"
  expect_file "A installed LICENSE (MPL-2.0)" "$PFX_A/app/LICENSE"
  if [ -f "$PFX_A/app/LICENSE" ]; then
    if [ "$(sha256sum "$PFX_A/app/LICENSE" | awk '{print $1}')" = "$MPL2_SHA" ]; then pass "A installed LICENSE sha256 matches official MPL-2.0"; else fail "A installed LICENSE sha256 mismatch"; fi
  fi
expect_file "A installed probe.env" "$PFX_A/probe.env"
expect_file "A installed copied installer" "$PFX_A/install-probe.sh"
expect_file "A wrote node.json" "$DATA_A/node.json"
expect_file "A installed systemd unit" "$UNIT_A"
expect_contains "A probe.env center" "$PFX_A/probe.env" "PROBE_CENTER_URL=$CENTER"
expect_contains "A probe.env live capture" "$PFX_A/probe.env" "PROBE_CAPTURE_MODE=live"
  expect_contains "A probe.env edition release" "$PFX_A/probe.env" "NDR_EDITION=release"
  if [ ! -e "$PFX_A/app/backend/app/seeds" ] && [ ! -e "$PFX_A/app/backend/app/domains/capture/demo_pcap.py" ]; then pass "A installed app excludes demo modules"; else fail "A installed app still contains demo modules"; fi
expect_contains "A probe.env interface" "$PFX_A/probe.env" "PROBE_CAPTURE_INTERFACE=eth0"
expect_contains "A probe.env ca cert" "$PFX_A/probe.env" "PROBE_CA_CERT=$PFX_A/ca/center-ca.pem"
expect_file "A copied CA file" "$PFX_A/ca/center-ca.pem"
expect_contains "A unit user" "$UNIT_A" "User=sulan-probe"
expect_contains "A unit CAP_NET_RAW" "$UNIT_A" "CAP_NET_RAW"
expect_contains "A unit disables bytecode" "$UNIT_A" "PYTHONDONTWRITEBYTECODE=1"
expect_contains "A unit env file" "$UNIT_A" "EnvironmentFile=$PFX_A/probe.env"
expect_contains "A unit ExecStart runs run_probe.sh via sh" "$UNIT_A" "ExecStart=/bin/sh $PFX_A/app/deploy/probe/run_probe.sh run"
expect_not_contains "A unit does not run run_probe.sh with python" "$UNIT_A" "python -B $PFX_A/app/deploy/probe/run_probe.sh"
if awk 'BEGIN{u=0;s=0;bad=0;ok=0} /^\[Unit\]/{u=1;s=0;next} /^\[Service\]/{u=0;s=1;next} /^\[/{u=0;s=0} u && /^StartLimitIntervalSec=60/{ok=1} s && /^StartLimit(IntervalSec|Burst)=/{bad=1} END{exit !(ok && !bad)}' "$UNIT_A"; then pass "A unit StartLimit keys are in [Unit]"; else fail "A unit StartLimit keys are in [Unit]"; fi
expect_not_contains "A unit has no unreplaced placeholders" "$UNIT_A" "@PROBE_DIR@"
expect_contains "A node.json node id" "$DATA_A/node.json" '"node_id": "mock-node-1"'
expect_contains "mock log systemctl enable" "$MOCK_LOG" "enable sulan-probe"
expect_contains "mock log systemctl restart" "$MOCK_LOG" "restart sulan-probe"
expect_contains "mock log useradd" "$MOCK_LOG" "useradd"
expect_contains "mock log pip offline find-links" "$MOCK_LOG" "--no-index"
expect_contains "mock log pip wheelhouse arch" "$MOCK_LOG" "wheelhouse/$ARCH"
expect_contains "mock log pip no-compile" "$MOCK_LOG" "--no-compile"
expect_contains "mock log pip requirements.lock" "$MOCK_LOG" "requirements.lock"
VENV_A="$(find "$PFX_A/venvs" -maxdepth 1 -mindepth 1 -type d | head -1)"
RUNTIME_OUT="$(env PATH="$MOCK_BIN:$ORIG_PATH" NDR_TEST_REAL_PYTHON="$REAL_PY" PYTHONPATH="$PFX_A/app/backend" bash "$VENV_A/bin/python" -B -c 'import fastapi, httpx, pydantic, sqlalchemy, probe; import probe.agent; print("probe-runtime-ok")' 2>&1)"; rc_runtime=$?
expect_rc_zero "installed app runtime import check exits 0" "$rc_runtime"
if [ "$RUNTIME_OUT" = "probe-runtime-ok" ]; then pass "installed app runtime import check output"; else fail "installed app runtime import check output ($RUNTIME_OUT)"; fi
if [ "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-probe" 2>/dev/null)" = "active" ]; then pass "A service active in mock systemd"; else fail "A service active in mock systemd"; fi
if grep -Fq -- "600 $PFX_A/.probe.env.tmp." "$CHMOD_LOG"; then pass "A probe.env chmod 600 invoked before install"; else fail "A probe.env chmod 600 not observed"; fi
if grep -Fq -- "600 $DATA_A/node.json" "$CHMOD_LOG"; then pass "A node.json chmod 600 invoked after enrollment"; else fail "A node.json chmod 600 not observed"; fi
case "$(uname -s 2>/dev/null || true)" in
  Linux*)
    [ "$(stat -c "%a" "$PFX_A/probe.env" 2>/dev/null)" = "600" ] && pass "A probe.env effective mode 600" || fail "A probe.env effective mode not 600"
    [ "$(stat -c "%a" "$DATA_A/node.json" 2>/dev/null)" = "600" ] && pass "A node.json effective mode 600" || fail "A node.json effective mode not 600"
    ;;
esac
expect_count_zero "A install has zero pyc/__pycache__" "$(count_pyc "$SYS_A")"
assert_token_absent "A token absent from logs, env, unit, center log, installed tree" "$LOG_A" "$DRY_A" "$PFX_A" "$DATA_A" "$UNIT_A" "$WORK_DIR/center.log" "$WORK_DIR/center.out"

STATUS_A="$WORK_DIR/status-a.log"
run_inst status --sysroot "$SYS_A" >"$STATUS_A" 2>&1; rc_st=$?
expect_rc_zero "status A exits 0" "$rc_st"
expect_contains "status A installed=yes" "$STATUS_A" "installed: yes"
expect_contains "status A service active" "$STATUS_A" "service: active"
expect_contains "status A node name" "$STATUS_A" "node_name: probe-a"
expect_contains "status A group reflects center token group" "$STATUS_A" "group: default"
expect_contains "status A capture live" "$STATUS_A" "capture_mode: live"
expect_contains "status A interface" "$STATUS_A" "capture_interface: eth0"
expect_contains "status A tls=ca" "$STATUS_A" "tls: ca"
expect_not_contains "status A hides node_secret" "$STATUS_A" "mocksecret"
assert_token_absent "status A output contains no token" "$STATUS_A"

# idempotent upgrade: reuse node.json (no token needed), switch to --insecure + new interface
LOG_A2="$WORK_DIR/install-a-upgrade.log"
run_inst install --center "$CENTER" --interface ens192 --sysroot "$SYS_A" --insecure >"$LOG_A2" 2>&1; rc_a2=$?
expect_rc_zero "upgrade A without token (node reuse, --insecure) exits 0" "$rc_a2"
expect_contains "upgrade A reuses node id" "$DATA_A/node.json" '"node_id": "mock-node-1"'
VENV_COUNT="$(find "$PFX_A/venvs" -maxdepth 1 -mindepth 1 -type d | wc -l | tr -d " ")"
expect_count_zero "upgrade A keeps exactly one venv" "$((VENV_COUNT - 1))"
expect_contains "upgrade A probe.env insecure" "$PFX_A/probe.env" "PROBE_TLS_INSECURE=1"
  expect_contains "upgrade A interface updated" "$PFX_A/probe.env" "PROBE_CAPTURE_INTERFACE=ens192"
  if [ -f "$PFX_A/app/LICENSE" ] && [ "$(sha256sum "$PFX_A/app/LICENSE" | awk '{print $1}')" = "$MPL2_SHA" ]; then pass "upgrade A preserves LICENSE (MPL-2.0)"; else fail "upgrade A lost or changed LICENSE"; fi
ENROLL_COUNT="$(grep -c "POST /api/v1/probe/enroll -> 201" "$WORK_DIR/center.log" 2>/dev/null || true)"
if [ "$ENROLL_COUNT" = "1" ]; then pass "upgrade A did not re-enroll (1 enroll total)"; else fail "upgrade A enroll count is $ENROLL_COUNT (expected 1)"; fi
STATUS_A2="$WORK_DIR/status-a2.log"
run_inst status --sysroot "$SYS_A" >"$STATUS_A2" 2>&1
expect_contains "status A after upgrade tls=insecure" "$STATUS_A2" "tls: insecure"
expect_contains "status A after upgrade interface" "$STATUS_A2" "capture_interface: ens192"
assert_token_absent "upgrade A logs/tree contain no token" "$LOG_A2" "$PFX_A" "$DATA_A"

# --- instance C: TLS verification failure (no --ca-cert/--insecure) rolls back cleanly ---
SYS_C="$WORK_DIR/sysroot-c"; mkdir -p "$SYS_C"
LOG_C="$WORK_DIR/install-c.log"
run_inst install --center "$CENTER" --token-file "$TOKEN_FILE" --name probe-c --user sulan-probe-c --sysroot "$SYS_C" >"$LOG_C" 2>&1; rc_c=$?
expect_rc_nonzero "install C with untrusted self-signed cert fails" "$rc_c"
expect_no_dir "install C rollback removed prefix" "$SYS_C/opt/sulan-probe"
expect_no_dir "install C rollback removed data dir" "$SYS_C/var/lib/sulan-probe"
expect_no_file "install C rollback removed unit" "$SYS_C/etc/systemd/system/sulan-probe.service"
if id_exists sulan-probe-c; then fail "install C rollback removed created user"; else pass "install C rollback removed created user"; fi
assert_token_absent "install C log contains no token" "$LOG_C"

# --- instance D: wrong enrollment token rejected (401) and rolled back ---
SYS_D="$WORK_DIR/sysroot-d"; mkdir -p "$SYS_D"
WRONG_TOKEN="$WORK_DIR/wrong-token.txt"; printf "%s" "wrong-enroll-token-value" >"$WRONG_TOKEN"; chmod 600 "$WRONG_TOKEN"
LOG_D="$WORK_DIR/install-d.log"
run_inst install --center "$CENTER" --token-file "$WRONG_TOKEN" --name probe-d --user sulan-probe-d --sysroot "$SYS_D" --ca-cert "$CERT_FILE" >"$LOG_D" 2>&1; rc_d=$?
expect_rc_nonzero "install D with wrong token fails" "$rc_d"
expect_no_dir "install D rollback removed prefix" "$SYS_D/opt/sulan-probe"
expect_no_dir "install D rollback removed data dir" "$SYS_D/var/lib/sulan-probe"
expect_no_file "install D rollback removed unit" "$SYS_D/etc/systemd/system/sulan-probe.service"
if id_exists sulan-probe-d; then fail "install D rollback removed created user"; else pass "install D rollback removed created user"; fi

# --- instance B: --insecure + PROBE_ENROLL_TOKEN env (not argv), uninstall --purge ---
SYS_B="$WORK_DIR/sysroot-b"; mkdir -p "$SYS_B"
LOG_B="$WORK_DIR/install-b.log"
PROBE_ENROLL_TOKEN="$TOKEN" run_inst install --center "$CENTER" --name probe-b --user sulan-probe-b --interface ens192 --sysroot "$SYS_B" --insecure >"$LOG_B" 2>&1; rc_b=$?
expect_rc_zero "install B (--insecure + env token) exits 0" "$rc_b"
PFX_B="$SYS_B/opt/sulan-probe"; DATA_B="$SYS_B/var/lib/sulan-probe"; UNIT_B="$SYS_B/etc/systemd/system/sulan-probe.service"
expect_file "B installed probe.env" "$PFX_B/probe.env"
expect_file "B wrote node.json" "$DATA_B/node.json"
expect_contains "B probe.env insecure" "$PFX_B/probe.env" "PROBE_TLS_INSECURE=1"
expect_contains "B probe.env interface" "$PFX_B/probe.env" "PROBE_CAPTURE_INTERFACE=ens192"
expect_contains "B node id second enrollment" "$DATA_B/node.json" '"node_id": "mock-node-2"'
STATUS_B="$WORK_DIR/status-b.log"
run_inst status --sysroot "$SYS_B" >"$STATUS_B" 2>&1; rc_stb=$?
expect_rc_zero "status B exits 0" "$rc_stb"
expect_contains "status B tls=insecure" "$STATUS_B" "tls: insecure"
expect_contains "status B service active" "$STATUS_B" "service: active"
assert_token_absent "B token absent from logs, env, unit, installed tree" "$LOG_B" "$PFX_B" "$DATA_B" "$UNIT_B" "$STATUS_B" "$WORK_DIR/center.log" "$WORK_DIR/center.out"

LOG_B_UN="$WORK_DIR/uninstall-b.log"
run_inst uninstall --sysroot "$SYS_B" --user sulan-probe-b --purge >"$LOG_B_UN" 2>&1; rc_bun=$?
expect_rc_zero "uninstall B --purge exits 0" "$rc_bun"
expect_no_dir "uninstall B removed prefix" "$PFX_B"
expect_no_dir "uninstall B --purge removed data" "$DATA_B"
expect_no_file "uninstall B removed unit" "$UNIT_B"
if id_exists sulan-probe-b; then fail "uninstall B removed service user"; else pass "uninstall B removed service user"; fi
if [ "$(cat "$MOCK_STATE_DIR/systemd.state.sulan-probe" 2>/dev/null)" = "inactive" ]; then pass "uninstall B leaves service inactive"; else fail "uninstall B leaves service inactive"; fi

# --- uninstall A without --purge retains data ---
LOG_A_UN="$WORK_DIR/uninstall-a.log"
run_inst uninstall --sysroot "$SYS_A" >"$LOG_A_UN" 2>&1; rc_aun=$?
expect_rc_zero "uninstall A (default) exits 0" "$rc_aun"
expect_no_dir "uninstall A removed prefix" "$PFX_A"
expect_no_file "uninstall A removed unit" "$UNIT_A"
expect_dir "uninstall A retains data dir" "$DATA_A"
expect_file "uninstall A retains node.json in data" "$DATA_A/node.json"
expect_contains "uninstall A output notes data retained" "$LOG_A_UN" "数据目录"
if id_exists sulan-probe; then fail "uninstall A removed service user"; else pass "uninstall A removed service user"; fi

# --- final hygiene ---
TOKEN_IN_WORK="$(grep -RIl -- "$TOKEN" "$WORK_DIR" 2>/dev/null | grep -Ev "/(enroll-token.txt|wrong-token.txt)$" | head -3 | tr "\n" " ")"
if [ -z "$TOKEN_IN_WORK" ]; then pass "enrollment token did not leak into test artifacts (except source token file)"; else fail "enrollment token leaked into test artifacts: $TOKEN_IN_WORK"; fi
echo "==== t52 probe installer verification: PASS=$PASS FAIL=$FAIL ===="
if [ "$FAIL" != "0" ]; then printf "FAILED:%b\n" "$FAILED_LIST"; fi
if [ "$KEEP_WORK" != "1" ]; then :; fi
[ "$FAIL" = "0" ]
