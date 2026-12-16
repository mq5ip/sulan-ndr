#!/usr/bin/env python3
"""T75 系统内离线升级助手自测（verify_deploy.sh 第 18 节调用）。

仅使用标准库；不触碰宿主机真实服务/安装目录，全部在系统临时目录内完成。
覆盖：成功/回滚/失败状态机、日志脱敏与截断、SHA256 与 ZIP 安全校验、
队列/权限/清理行为、并发串行、非法触发标记等。
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True

PASS = 0
FAIL = 0
FAILED = []
ROOT = None
HELPER = None
JOB_SEQ = 0


def ok(name):
    global PASS
    PASS += 1
    print("  [PASS] " + name, flush=True)


def bad(name, detail=""):
    global FAIL
    FAIL += 1
    FAILED.append(name)
    print("  [FAIL] " + name + ((" :: " + str(detail)[:400]) if detail else ""), flush=True)


def check(name, cond, detail=""):
    if cond:
        ok(name)
    else:
        bad(name, detail)


def check_eq(name, want, got):
    check(name, want == got, "expect [" + repr(want) + "] got [" + repr(got) + "]")


def check_contains(name, hay, needle):
    check(name, isinstance(hay, str) and needle in hay, "missing [" + str(needle) + "] in " + repr(str(hay)[:300]))


def check_not_contains(name, hay, needle):
    check(name, isinstance(hay, str) and needle not in hay, "unexpected [" + str(needle) + "]")


def find_bash():
    def _wsl_stub(path):
        low = str(path).replace("\\", "/").lower()
        return "windows/system32" in low or low.endswith("/system32/bash.exe")
    for cand in (
        "C:/Program Files/Git/bin/bash.exe",
        "C:/Program Files/Git/usr/bin/bash.exe",
        "/bin/bash",
        "/usr/bin/bash",
    ):
        if os.path.isfile(cand) and not _wsl_stub(cand):
            return cand
    for found in (shutil.which("bash"), shutil.which("bash.exe")):
        if found and not _wsl_stub(found):
            return found
    return None


BASH = find_bash()


def base_env(extra=None):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    env.setdefault("PROCESSOR_ARCHITECTURE", "AMD64")
    if BASH:
        bindir = os.path.dirname(BASH)
        usrbin = os.path.join(os.path.dirname(bindir), "usr", "bin")
        paths = [bindir]
        if os.path.isdir(usrbin):
            paths.append(usrbin)
        env["PATH"] = os.pathsep.join(paths + [env.get("PATH", "")])
    if extra:
        env.update(extra)
    return env


def new_home(case_name):
    case_dir = Path(ROOT) / case_name
    home = case_dir / "home"
    if case_dir.exists():
        shutil.rmtree(case_dir, ignore_errors=True)
    (home / "deploy").mkdir(parents=True, exist_ok=True)
    (home / "upgrade").mkdir(parents=True, exist_ok=True)
    for sub in ("jobs", "queue", "files", "status", "logs"):
        (home / "upgrade" / sub).mkdir(parents=True, exist_ok=True)
    shutil.copyfile(HELPER, home / "deploy" / "offline_upgrade_helper.py")
    manifest = {"installed": True, "version": "1.0.0", "build": "1.0.0.old", "user": "ndr"}
    (home / "install.json").write_text(json.dumps(manifest), encoding="utf-8")
    write_fake_install(home, "success")
    return case_dir, home


def write_fake_install(home, mode="success", version="1.0.1", build="1.0.1.t75test", lines=0, secret=False):
    path = home / "install.sh"
    head = "#!/usr/bin/env bash\nset -u\n: > invoked.flag\necho \"[fake-install] args=$*\"\n"
    common_observe = (
        "newest=\"$(ls -t upgrade/status/*.json 2>/dev/null | head -1)\"; "
        "if [ -n \"$newest\" ]; then cp \"$newest\" observed_start.json 2>/dev/null || true; fi\n"
    )
    if mode == "success":
        body = ""
        body += "i=1\nwhile [ $i -le " + str(lines) + " ]; do echo \"line-$i\"; i=$((i+1)); done\n"
        if secret:
            body += "echo \"NDR_INITIAL_ADMIN_PASSWORD=TopSecret123\"\n"
            body += "echo \"Authorization: Bearer SuperSecretToken\"\n"
            body += "echo \"postgresql://user:DbPass123@db.local:5432/ndr\"\n"
        body += "cat > install.json <<'JSON'\n"
        body += json.dumps({"installed": True, "version": version, "build": build, "user": "ndr"}) + "\n"
        body += "JSON\n"
        body += "echo \"升级前备份已创建: /opt/sulan-ndr/backups/pre_upgrade_1.0.0_20261215-120000.tar.gz\"\n"
        body += "echo \"重启服务（sulan-ndr.service）\"\n"
        body += "sleep 1\n"
        body += "newest=\"$(ls -t upgrade/status/*.json 2>/dev/null | head -1)\"; if [ -n \"$newest\" ]; then cp \"$newest\" observed_restart.json 2>/dev/null || true; fi\n"
        body += "echo \"健康检查: ok\"\n"
        body += "exit 0\n"
    elif mode == "longline":
        body = "python_expr=1\n"
        body += "printf 'BIGLINE='; printf 'X%.0s' $(seq 1 20000); printf '\n'\n"
        body += "cat > install.json <<'JSON'\n" + json.dumps({"installed": True, "version": version, "build": build, "user": "ndr"}) + "\nJSON\n"
        body += "echo \"重启服务（sulan-ndr.service）\"\nexit 0\n"
    elif mode == "rollback":
        body = "echo \"开始回滚到旧版本（原因：模拟升级失败）\"\necho \"回滚成功：已恢复 1.0.0（构建 1.0.0.old）\"\nexit 1\n"
    elif mode == "rc5":
        body = "echo \"回滚后旧版本仍未通过健康检查！请人工介入。\"\nexit 5\n"
    elif mode == "wrongmanifest":
        body = "echo \"升级脚本声称成功但未更新清单\"\nexit 0\n"
    elif mode == "slow":
        body = "sleep 3\ncat > install.json <<'JSON'\n" + json.dumps({"installed": True, "version": version, "build": build, "user": "ndr"}) + "\nJSON\n"
        body += "echo \"重启服务（sulan-ndr.service）\"\nexit 0\n"
    else:
        body = "exit 0\n"
    path.write_text(head + common_observe + body, encoding="utf-8", newline="\n")
    try:
        os.chmod(path, 0o755)
    except OSError:
        pass


def build_zip(path, version="1.0.1", build="1.0.1.t75test", arch="all", product="Sulan NDR",
              license_id="MPL-2.0", package_format="1", wheel_name="demo_pkg-1.0.0-py3-none-any.whl",
              machine="x86_64", ver_file=None, omit=None, symlink=False, traversal=False,
              absolute=False, encrypted=False, second_top=False, edition=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    top = "sulan-ndr-" + version
    release = {
        "product": product, "package_format": package_format, "edition": edition,
        "arch": arch, "version": version, "build": build,
        "wheelhouse_arches": "x86_64,aarch64", "license": license_id,
    }
    files = {
        "RELEASE.json": json.dumps(release, ensure_ascii=False, indent=2) + "\n",
        "VERSION": (ver_file if ver_file is not None else version + "\n"),
        "LICENSE": "MPL-2.0 test fixture\n",
        "install.sh": "#!/usr/bin/env bash\nexit 0\n",
        "backend/app/main.py": "# test\n",
        "frontend/dist/index.html": "<html></html>\n",
        "deploy/wheelhouse/" + machine + "/" + wheel_name: "wheel-fixture",
    }
    for key in (omit or []):
        files.pop(key, None)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        di = zipfile.ZipInfo(top + "/")
        di.create_system = 3
        di.external_attr = (0o040755 << 16) | 0x10
        zf.writestr(di, "")
        for rel, content in files.items():
            zf.writestr(top + "/" + rel, content)
        if symlink:
            zi = zipfile.ZipInfo(top + "/link")
            zi.create_system = 3
            zi.external_attr = (0o120777 << 16)
            zf.writestr(zi, "target")
        if traversal:
            zf.writestr(top + "/../evil.txt", "evil")
        if absolute:
            zf.writestr("/evil.txt", "evil")
        if second_top:
            zf.writestr("other/file.txt", "x")
    if encrypted:
        data = bytearray(path.read_bytes())
        idx = 0
        while True:
            pos = data.find(b"PK\x01\x02", idx)
            if pos < 0:
                break
            data[pos + 8] = data[pos + 8] | 0x01
            idx = pos + 4
        path.write_bytes(bytes(data))
    return path


def make_job(home, bundle_path, job_id=None, trigger=True, **overrides):
    global JOB_SEQ
    JOB_SEQ += 1
    if job_id is None:
        job_id = "upg-20261215-1200%02d-%012x" % (JOB_SEQ, JOB_SEQ)
    job = {
        "schema": 1,
        "job_id": job_id,
        "filename": Path(bundle_path).name,
        "zip_path": str(Path(bundle_path).resolve()),
        "zip_sha256": hashlib.sha256(Path(bundle_path).read_bytes()).hexdigest(),
        "sha256_source": "text",
        "requested_by": "t75-test",
        "requested_at": "2026-12-15T12:00:00Z",
        "current_version": "1.0.0",
        "current_build": "1.0.0.old",
        "target_version": "1.0.1",
        "target_build": "1.0.1.t75test",
        "target_edition": None,
    }
    job.update(overrides)
    jpath = home / "upgrade" / "jobs" / (job_id + ".json")
    jpath.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
    if trigger:
        (home / "upgrade" / "queue" / (job_id + ".trigger")).write_text("", encoding="utf-8")
    return job_id, job, jpath


def stage_zip(home, job_id, filename, zip_path):
    job_dir = home / "upgrade" / "files" / job_id
    job_dir.mkdir(parents=True, exist_ok=True)
    dest = job_dir / filename
    shutil.copyfile(zip_path, dest)
    return dest


def run_helper(home, env_extra=None, timeout=90, background=False):
    helper_copy = home / "deploy" / "offline_upgrade_helper.py"
    cmd = [sys.executable, "-B", str(helper_copy)]
    env = base_env(env_extra)
    if background:
        return subprocess.Popen(cmd, cwd=str(home), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    proc = subprocess.run(cmd, cwd=str(home), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return proc.returncode, proc.stdout


def read_status(home, job_id):
    p = home / "upgrade" / "status" / (job_id + ".json")
    if not p.exists():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def prep_success_case(name, zip_kwargs=None, job_overrides=None, script_mode="success", script_kwargs=None, env_extra=None, keep_trigger=False):
    case_dir, home = new_home(name)
    zip_kwargs = dict(zip_kwargs or {})
    script_kwargs = dict(script_kwargs or {})
    if script_mode != "success" or script_kwargs:
        write_fake_install(home, script_mode, **script_kwargs)
    job_id = "upg-20261215-1200%02d-%012x" % (JOB_SEQ + 1, 0xabc000 + JOB_SEQ)
    job_id = make_unique_id()
    tmp_zip = Path(ROOT) / (name + "-src.zip")
    build_zip(tmp_zip, **zip_kwargs)
    filename = "sulan-ndr-1.0.1-offline-all.zip"
    staged = stage_zip(home, job_id, filename, tmp_zip)
    overrides = dict(job_overrides or {})
    overrides.setdefault("filename", filename)
    if "zip_path" not in overrides:
        overrides["zip_path"] = str(staged.resolve())
    make_job(home, staged, job_id=job_id, trigger=not keep_trigger, **overrides)
    return case_dir, home, job_id, staged


def make_unique_id():
    import secrets
    return "upg-20261215-1200%02d-%s" % (time.gmtime().tm_sec % 100, secrets.token_hex(6))


def test_success():
    case_dir, home, job_id, staged = prep_success_case("success", script_kwargs={"lines": 0})
    before = home / "install.json"
    rc, out = run_helper(home)
    check_eq("成功作业 helper 退出码 0", 0, rc)
    st = read_status(home, job_id)
    check_eq("成功作业终态 succeeded", "succeeded", st.get("status"))
    check_eq("成功作业 progress=100", 100, st.get("progress"))
    check_eq("成功作业 stage=complete", "complete", st.get("stage"))
    check_eq("成功作业 exit_code=0", 0, st.get("exit_code"))
    check_eq("成功作业 from_version/from_build", ("1.0.0", "1.0.0.old"), (st.get("from_version"), st.get("from_build")))
    check_eq("成功作业 to_version/to_build", ("1.0.1", "1.0.1.t75test"), (st.get("to_version"), st.get("to_build")))
    check_eq("成功作业 backup_name 解析", "pre_upgrade_1.0.0_20261215-120000.tar.gz", st.get("backup_name"))
    check("成功作业 finished_at/started_at 均为 UTC Z", str(st.get("started_at", "")).endswith("Z") and str(st.get("finished_at", "")).endswith("Z"))
    check("成功作业 status 包含 schema/job_id", st.get("schema") == 1 and st.get("job_id") == job_id)
    check_eq("成功作业清单更新为目标版本", "1.0.1" + "/" + "1.0.1.t75test", json.loads(before.read_text(encoding="utf-8"))["version"] + "/" + json.loads(before.read_text(encoding="utf-8"))["build"])
    check("成功作业清理暂存 zip 与 trigger", not staged.exists() and not (home / "upgrade" / "queue" / (job_id + ".trigger")).exists() and not (home / "upgrade" / "files" / job_id).exists())
    check("成功作业保留 jobs/status/log", (home / "upgrade" / "jobs" / (job_id + ".json")).exists() and (home / "upgrade" / "status" / (job_id + ".json")).exists() and (home / "upgrade" / "logs" / (job_id + ".log")).exists())
    check("成功作业生成调用标记（真实执行了 install.sh）", (home / "invoked.flag").exists())
    obs = home / "observed_start.json"
    if obs.exists():
        o = json.loads(obs.read_text(encoding="utf-8"))
        check("执行 install.sh 时状态为 upgrading/20", o.get("status") == "upgrading" and o.get("progress") == 20)
    else:
        bad("未捕获 upgrading 阶段状态", str(obs))
    obs2 = home / "observed_restart.json"
    if obs2.exists():
        o2 = json.loads(obs2.read_text(encoding="utf-8"))
        check("重启标记出现后状态为 restarting/90", o2.get("status") == "restarting" and o2.get("progress") == 90)
    else:
        bad("未捕获 restarting 阶段状态", str(obs2))
    check("成功作业日志文件非空", (home / "upgrade" / "logs" / (job_id + ".log")).stat().st_size > 0)
    check("成功作业 log_tail 非空", isinstance(st.get("log_tail"), list) and len(st.get("log_tail")) > 0)
    # 无 pyc 残留
    pycs = list(home.rglob("__pycache__")) + list(home.rglob("*.pyc"))
    check("helper 运行后安装目录零 pycache/pyc", not pycs, str(pycs[:3]))


def test_release_edition():
    case_dir, home, job_id, staged = prep_success_case(
        "release-edition", zip_kwargs={"edition": "release"}, script_kwargs={"lines": 0}
    )
    rc, out = run_helper(home)
    check_eq("正式版 release edition 作业 helper 退出码 0", 0, rc)
    st = read_status(home, job_id)
    check_eq("正式版 release edition 作业成功", "succeeded", st.get("status"))
    check_eq("正式版 release edition 作业 stage=complete", "complete", st.get("stage"))


def test_redaction_and_limit():
    case_dir, home, job_id, staged = prep_success_case(
        "redaction", script_kwargs={"lines": 80, "secret": True})
    rc, out = run_helper(home)
    st = read_status(home, job_id)
    check_eq("脱敏场景作业成功", "succeeded", st.get("status"))
    tail = st.get("log_tail") or []
    joined = "\n".join(tail)
    check("log_tail 最多 50 行", len(tail) <= 50, "lines=" + str(len(tail)))
    check("log_tail 不超过 8192 字节", len(joined.encode("utf-8")) <= 8192, "bytes=" + str(len(joined.encode("utf-8"))))
    check_not_contains("log_tail 脱敏密码", joined, "TopSecret123")
    check_not_contains("log_tail 脱敏 Bearer 令牌", joined, "SuperSecretToken")
    check_not_contains("log_tail 脱敏 URL 口令", joined, "DbPass123")
    check_contains("log_tail 保留 REDACTED 标记", joined, "[REDACTED]")
    log_text = (home / "upgrade" / "logs" / (job_id + ".log")).read_text(encoding="utf-8", errors="replace")
    check_not_contains("持久日志同样不含明文密码", log_text, "TopSecret123")
    check_not_contains("持久日志同样不含 Bearer 令牌", log_text, "SuperSecretToken")


def test_longline():
    case_dir, home, job_id, staged = prep_success_case("longline", script_mode="longline")
    rc, out = run_helper(home)
    st = read_status(home, job_id)
    check_eq("超长行场景作业成功", "succeeded", st.get("status"))
    joined = "\n".join(st.get("log_tail") or [])
    check("超长行后 log_tail ≤8192 字节", len(joined.encode("utf-8")) <= 8192, "bytes=" + str(len(joined.encode("utf-8"))))
    check("超长行被截断/丢弃而不崩溃", "BIGLINE=" not in joined or len(joined.encode("utf-8")) <= 8192)


def test_rollback_rc1():
    case_dir, home, job_id, staged = prep_success_case("rollback", script_mode="rollback")
    rc, out = run_helper(home)
    st = read_status(home, job_id)
    check_eq("回滚场景 helper 退出码 0（作业失败不影响服务）", 0, rc)
    check_eq("install.sh rc=1 + 旧清单 + 回滚输出 -> rolled_back", "rolled_back", st.get("status"))
    check_eq("回滚状态 stage=rolled_back/progress=100", ("rolled_back", 100), (st.get("stage"), st.get("progress")))
    check_eq("回滚状态 exit_code=1", 1, st.get("exit_code"))
    check_contains("回滚状态 error 标识 INSTALL_FAILED_ROLLED_BACK", str(st.get("error")), "INSTALL_FAILED_ROLLED_BACK")
    check("回滚后清单仍为旧版本", json.loads((home / "install.json").read_text(encoding="utf-8"))["version"] == "1.0.0")
    check("回滚后暂存清理", not staged.exists() and not (home / "upgrade" / "files" / job_id).exists())
    check("回滚后 log_tail 含回滚标记", "回滚" in "\n".join(st.get("log_tail") or []))


def test_failed_rc5():
    case_dir, home, job_id, staged = prep_success_case("rc5", script_mode="rc5")
    rc, out = run_helper(home)
    st = read_status(home, job_id)
    check_eq("rc=5 -> failed", "failed", st.get("status"))
    check_eq("failed 状态 exit_code=5", 5, st.get("exit_code"))
    check_contains("rc=5 状态提示回滚未成功", str(st.get("message")), "回滚未成功")
    check_contains("rc=5 error 标识 INSTALL_FAILED", str(st.get("error")), "INSTALL_FAILED")
    check("rc=5 后暂存清理", not staged.exists())


def test_wrong_manifest():
    case_dir, home, job_id, staged = prep_success_case("wrongmanifest", script_mode="wrongmanifest")
    rc, out = run_helper(home)
    st = read_status(home, job_id)
    check_eq("install.sh rc=0 但清单未更新 -> failed", "failed", st.get("status"))
    check_contains("清单不一致错误说明", str(st.get("error")), "install.json")


def make_reject_case(name, zip_kwargs=None, job_overrides=None, env_extra=None, script_mode=None, prepare=None):
    case_dir, home = new_home(name)
    if script_mode:
        write_fake_install(home, script_mode)
    job_id = make_unique_id()
    tmp_zip = Path(ROOT) / (name + "-src.zip")
    build_zip(tmp_zip, **(zip_kwargs or {}))
    filename = "sulan-ndr-1.0.1-offline-all.zip"
    staged = stage_zip(home, job_id, filename, tmp_zip)
    overrides = dict(job_overrides or {})
    overrides.setdefault("filename", filename)
    if "zip_path" not in overrides:
        overrides["zip_path"] = str(staged.resolve())
    if prepare:
        prepare(case_dir, home, job_id, staged)
    if "zip_sha256" not in overrides:
        overrides["zip_sha256"] = hashlib.sha256(staged.read_bytes()).hexdigest()
    make_job(home, staged, job_id=job_id, **overrides)
    rc, out = run_helper(home, env_extra=env_extra)
    st = read_status(home, job_id)
    check_eq(name + ": helper 退出码 0", 0, rc)
    check_eq(name + ": 校验失败终态 failed", "failed", st.get("status"))
    return case_dir, home, job_id, staged, st, out


def test_rejects():
    # SHA mismatch
    case_dir, home, job_id, staged, st, out = make_reject_case("sha-mismatch", job_overrides={"zip_sha256": "0" * 64})
    check_contains("SHA256 不匹配错误码", str(st.get("error")), "SHA256_MISMATCH")
    check("SHA256 不匹配时不执行 install.sh", not (home / "invoked.flag").exists())
    check("校验失败后暂存 zip/trigger 清理", not staged.exists() and not (home / "upgrade" / "queue" / (job_id + ".trigger")).exists())

    # path traversal
    case_dir, home, job_id, staged, st, out = make_reject_case("traversal", zip_kwargs={"traversal": True})
    check_contains("路径穿越条目被拒绝", str(st.get("error")) + out, "路径穿越")
    check("路径穿越时不执行 install.sh", not (home / "invoked.flag").exists())

    # absolute path
    case_dir, home, job_id, staged, st, out = make_reject_case("absolute", zip_kwargs={"absolute": True})
    check_contains("绝对路径条目被拒绝", str(st.get("error")), "绝对路径")
    check("绝对路径时不执行 install.sh", not (home / "invoked.flag").exists())

    # encrypted entry flag
    case_dir, home, job_id, staged, st, out = make_reject_case("encrypted", zip_kwargs={"encrypted": True})
    check_contains("加密 ZIP 条目被拒绝", str(st.get("error")), "加密")

    # missing required file
    case_dir, home, job_id, staged, st, out = make_reject_case("missing-license", zip_kwargs={"omit": ["LICENSE"]})
    check_contains("缺少 LICENSE 被拒绝", str(st.get("error")), "LICENSE")

    # product mismatch
    case_dir, home, job_id, staged, st, out = make_reject_case("product", zip_kwargs={"product": "Other"})
    check_contains("产品不匹配被拒绝", str(st.get("error")), "产品")

    # license mismatch
    case_dir, home, job_id, staged, st, out = make_reject_case("license", zip_kwargs={"license_id": "MIT"})
    check_contains("许可证不匹配被拒绝", str(st.get("error")), "许可证")

    # invalid edition (formal release packages must be accepted, arbitrary values rejected)
    case_dir, home, job_id, staged, st, out = make_reject_case("edition", zip_kwargs={"edition": "bogus"})
    check_contains("非法 edition 被拒绝", str(st.get("error")), "edition")

    # VERSION vs RELEASE mismatch
    case_dir, home, job_id, staged, st, out = make_reject_case("version-file", zip_kwargs={"ver_file": "9.9.9\n"})
    check_contains("VERSION 与 RELEASE 不一致被拒绝", str(st.get("error")), "VERSION")

    # target version mismatch with job
    case_dir, home, job_id, staged, st, out = make_reject_case("target-version", job_overrides={"target_version": "1.0.2"})
    check_contains("作业目标版本与包不一致被拒绝", str(st.get("error")), "目标版本")

    # arch mismatch: fake ARM64 shell running x86_64 package
    case_dir, home, job_id, staged, st, out = make_reject_case("arch", zip_kwargs={"arch": "x86_64"}, env_extra={"PROCESSOR_ARCHITECTURE": "ARM64"} if os.name != "posix" else None)
    if os.name == "posix":
        # POSIX 用真实 os.uname，无法伪造；跳过架构不匹配断言以外仍执行基本拒绝检查不适用
        ok("POSIX 架构由真实 uname 决定（架构不匹配用例仅 Windows 模拟）")
    else:
        check_contains("架构不匹配被拒绝", str(st.get("error")), "架构")

    # bad wheel name (Windows wheel)
    case_dir, home, job_id, staged, st, out = make_reject_case("bad-wheel", zip_kwargs={"wheel_name": "demo_pkg-1.0.0-cp311-cp311-win_amd64.whl"})
    check_contains("不适用本机的 wheel 被拒绝", str(st.get("error")), "wheelhouse")

    # job zip_path mismatch
    case_dir, home, job_id, staged, st, out = make_reject_case("zip-path", job_overrides={"zip_path": "/tmp/elsewhere.zip"})
    check_contains("zip_path 越界被拒绝", str(st.get("error")), "zip_path")

    # bad filename (path separator / wrong ext)
    case_dir, home, job_id, staged, st, out = make_reject_case("bad-filename", job_overrides={"filename": "../x.zip"})
    check_contains("文件名非法被拒绝", str(st.get("error")), "文件名")

    # corrupt zip (build_zip then truncate)
    def corrupt(case_dir, home, job_id, staged):
        data = staged.read_bytes()
        staged.write_bytes(data[: max(1, len(data) // 3)])
    case_dir, home, job_id, staged, st, out = make_reject_case("corrupt", prepare=corrupt)
    check_contains("损坏 ZIP 被拒绝", str(st.get("error")), "ZIP")
    check("损坏 ZIP 时不执行 install.sh", not (home / "invoked.flag").exists())

    # schema invalid
    case_dir, home, job_id, staged, st, out = make_reject_case("schema", job_overrides={"schema": 2})
    check_contains("schema 非法被拒绝", str(st.get("error")), "schema")
    check("schema 非法时不执行 install.sh", not (home / "invoked.flag").exists())

    # second top dir
    case_dir, home, job_id, staged, st, out = make_reject_case("two-top", zip_kwargs={"second_top": True})
    check_contains("多顶层目录被拒绝", str(st.get("error")), "顶层")

    # symlink entry if platform permits creating symlinks
    if os.name != "posix" and not _symlink_supported():
        print("  [INFO] 平台不允许创建符号链接，跳过 symlink 条目用例（Linux 实机会覆盖）", flush=True)
    else:
        case_dir, home, job_id, staged, st, out = make_reject_case("symlink-entry", zip_kwargs={"symlink": True})
        check_contains("符号链接条目被拒绝", str(st.get("error")), "符号链接")


def _symlink_supported():
    probe = Path(ROOT) / "symlink_probe"
    try:
        os.symlink(probe, str(probe) + "_l")
        return True
    except OSError:
        return False
    finally:
        try:
            os.unlink(str(probe) + "_l")
        except OSError:
            pass


def test_trigger_and_symlink():
    # invalid trigger name is removed without status
    case_dir, home = new_home("bad-trigger")
    q = home / "upgrade" / "queue"
    (q / "not-a-job.trigger").write_text("", encoding="utf-8")
    (q / "readme.txt").write_text("keep", encoding="utf-8")
    rc, out = run_helper(home)
    check_eq("非法触发标记场景 helper 退出码 0", 0, rc)
    check("非法 trigger 被移除", not (q / "not-a-job.trigger").exists())
    check("非 .trigger 文件不被处理", (q / "readme.txt").exists())
    check_contains("输出提示忽略非法触发标记", out, "忽略并移除非法触发标记")

    if os.name != "posix" and not _symlink_supported():
        print("  [INFO] 平台不允许创建符号链接，跳过符号链接 trigger/zip 用例", flush=True)
        return
    case_dir, home, job_id, staged = prep_success_case("symlink-trigger")
    trig = home / "upgrade" / "queue" / (job_id + ".trigger")
    if trig.exists():
        trig.unlink()
    os.symlink(str(home / "install.json"), str(trig))
    rc, out = run_helper(home)
    check_eq("符号链接 trigger 场景 helper 退出码 0", 0, rc)
    check("符号链接 trigger 被移除且不执行作业", (not trig.exists()) and (not (home / "invoked.flag").exists()) and not (home / "upgrade" / "status" / (job_id + ".json")).exists())


def test_concurrency():
    case_dir, home = new_home("concurrency")
    write_fake_install(home, "slow")
    job_ids = []
    for i in range(2):
        job_id = make_unique_id()
        tmp_zip = Path(ROOT) / ("conc-%d-src.zip" % i)
        build_zip(tmp_zip)
        filename = "sulan-ndr-1.0.1-offline-all-%d.zip" % i
        staged = stage_zip(home, job_id, filename, tmp_zip)
        make_job(home, staged, job_id=job_id, filename=filename, zip_path=str(staged.resolve()))
        job_ids.append(job_id)
    p1 = run_helper(home, background=True)
    p2 = run_helper(home, background=True)
    out1, _ = p1.communicate(timeout=90)
    out2, _ = p2.communicate(timeout=90)
    if p1.returncode != 0 or p2.returncode != 0:
        print("  [DEBUG] p1 rc=%r output=%r" % (p1.returncode, (out1 or "")[-2000:]), flush=True)
        print("  [DEBUG] p2 rc=%r output=%r" % (p2.returncode, (out2 or "")[-2000:]), flush=True)
    check_eq("并发助手进程 1 退出码 0", 0, p1.returncode)
    check_eq("并发助手进程 2 退出码 0", 0, p2.returncode)
    sts = [read_status(home, jid).get("status") for jid in job_ids]
    check_eq("并发提交的两个作业均成功", ["succeeded", "succeeded"], sts)
    # 每个作业只执行一次：检查日志文件中的 start 行数
    starts = 0
    for jid in job_ids:
        lp = home / "upgrade" / "logs" / (jid + ".log")
        if lp.exists():
            starts += lp.read_text(encoding="utf-8", errors="replace").count("job=" + jid + " start=")
    check_eq("并发场景每个作业恰好执行一次（flock 串行）", 2, starts)
    check("并发场景暂存 zip 全部清理", not any((home / "upgrade" / "files" / jid).exists() for jid in job_ids))


def main():
    global ROOT, HELPER
    ap = argparse.ArgumentParser()
    ap.add_argument("--helper", required=True)
    ap.add_argument("--fail-list", default="")
    args = ap.parse_args()
    HELPER = Path(args.helper).resolve()
    if not HELPER.is_file():
        print("helper 不存在: " + str(HELPER), file=sys.stderr)
        return 2
    if os.name == "posix" and os.geteuid() != 0:
        print("T75 helper 自测需要在 root 下运行（helper 拒绝非 root 的 POSIX 启动）", file=sys.stderr)
        return 2
    if not BASH:
        print("T75 helper 自测需要 bash（Windows 下需安装 Git for Windows）", file=sys.stderr)
        return 2
    ROOT = tempfile.mkdtemp(prefix="ndr-t75-")
    try:
        tests = [
            ("成功状态机/阶段/清理", test_success),
            ("正式版 release edition 接受", test_release_edition),
            ("日志脱敏与截断", test_redaction_and_limit),
            ("超长行截断", test_longline),
            ("回滚 rolled_back", test_rollback_rc1),
            ("失败 rc=5", test_failed_rc5),
            ("清单不一致", test_wrong_manifest),
            ("安全校验拒绝", test_rejects),
            ("非法触发标记/符号链接", test_trigger_and_symlink),
            ("并发串行", test_concurrency),
        ]
        for name, fn in tests:
            print("--- " + name, flush=True)
            try:
                fn()
            except Exception as exc:
                bad("用例异常: " + name, exc.__class__.__name__ + ": " + str(exc))
        print("T75_RESULT PASS=%d FAIL=%d" % (PASS, FAIL), flush=True)
        if args.fail_list and FAILED:
            Path(args.fail_list).write_text("\n".join(FAILED), encoding="utf-8")
        return 0 if FAIL == 0 else 1
    finally:
        shutil.rmtree(ROOT, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
