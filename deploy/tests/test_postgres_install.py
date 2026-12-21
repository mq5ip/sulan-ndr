from __future__ import annotations
import importlib.util, os, re, shutil, sys
from pathlib import Path
from types import SimpleNamespace
import pytest

DEPLOY = Path(__file__).resolve().parents[1]
SRC = DEPLOY.parent

def load():
    spec = importlib.util.spec_from_file_location("postgres_install_t38", DEPLOY / "postgres_install.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod

mod = load()

class FakeRunner:
    """Stateful command stub. No apt/dnf/systemctl/PostgreSQL process is started."""
    def __init__(self, root, *, family="apt", arch="x86_64", packages=(), preload="", running=True,
                 major=16, fail=None, fpr=None, dnf_binary="dnf"):
        self.root = Path(root); self.family = family; self.arch = arch
        self.packages = set(packages); self.preload_live = preload; self.preload_pending = preload
        self.running = running; self.major = major; self.fail = fail or ""
        self.fpr = fpr or {}; self.calls = []; self.dnf_binary = dnf_binary
        self.enabled = False; self.unit = "postgresql"

    def which(self, name):
        if name in {"dnf", "yum"} and name != self.dnf_binary: return None
        if name in {"psql", "postgres", "pg_isready"}: return None  # discovered only under the isolated root
        return "/usr/bin/" + name

    def create_pg(self):
        if self.family == "apt":
            b = self.root / f"usr/lib/postgresql/{self.major}/bin"; conf = self.root / f"var/lib/postgresql/{self.major}/main/postgresql.conf"
        else:
            b = self.root / f"usr/pgsql-{self.major}/bin"; conf = self.root / f"var/lib/pgsql/{self.major}/data/postgresql.conf"
        b.mkdir(parents=True, exist_ok=True); conf.parent.mkdir(parents=True, exist_ok=True)
        for name in ("psql", "postgres", "pg_isready", "initdb", f"postgresql-{self.major}-setup"):
            (b / name).touch(exist_ok=True)
        if not conf.exists(): conf.write_text("# stub config\n", encoding="utf-8")
        return b, conf

    def install_names(self, names):
        for name in names:
            base = Path(name).name
            if base == "postgresql-16" or base.startswith("postgresql-16_"):
                self.packages.add("postgresql-16"); self.create_pg()
            elif base == "postgresql-client-16" or base.startswith("postgresql-client-16_"):
                self.packages.add("postgresql-client-16")
            elif base == "timescaledb-2-postgresql-16" or base.startswith("timescaledb-2-postgresql-16_") or base.startswith("timescaledb-2-postgresql-16-"):
                self.packages.add("timescaledb-2-postgresql-16")
            elif base == "postgresql16-server" or base.startswith("postgresql16-server-"):
                self.packages.update({"postgresql16-server", "postgresql16"}); self.create_pg()
            elif base == "postgresql16" or (base.startswith("postgresql16-") and base.endswith(".rpm") and not base.startswith("postgresql16-contrib")):
                self.packages.add("postgresql16")
            elif base == "postgresql16-contrib" or base.startswith("postgresql16-contrib-"):
                self.packages.add("postgresql16-contrib")

    def run(self, argv, *, env=None, timeout=900, input=None):
        argv = list(map(str, argv)); self.calls.append(argv)
        if self.fail and self.fail in " ".join(argv):
            return mod.RunResult(1, "simulated package failure", "Problem: nothing provides libexample.so.1 needed by package")
        cmd = Path(argv[0]).name
        if cmd == "runuser":
            return self.run(argv[argv.index("--") + 1:])
        if cmd == "curl":
            dest = Path(argv[argv.index("--output") + 1]); dest.write_text(argv[-1], encoding="utf-8"); return mod.RunResult(0)
        if cmd == "gpg":
            if "--show-keys" in argv:
                marker = Path(argv[-1]).read_text(encoding="utf-8")
                fp = self.fpr.get("timescale" if "packagecloud" in marker else "pgdg",
                                  mod.TIMESCALE_FPR if "packagecloud" in marker else mod.PGDG_FPR)
                return mod.RunResult(0, "tru::1:1:1:1:1:1:1\npub:u:4096:1:ABCD:1:::::\nfpr:::::::::" + fp + ":\nuid:::::::::key:::::\n")
            if "--dearmor" in argv:
                text = Path(argv[-1]).read_bytes(); Path(argv[argv.index("--output") + 1]).write_bytes(text)
                return mod.RunResult(0)
            return mod.RunResult(0)
        if cmd in {"apt-get", "yum", self.dnf_binary} and argv[1:2] not in (["version"],):
            if cmd in {"dnf", "yum"}:
                if argv[1:2] == ["install"]:
                    self.install_names([x for x in argv[2:] if not x.startswith("-") and not x.startswith("http") and "pgdg-redhat-repo" not in Path(x).name])
                return mod.RunResult(0)
            if len(argv) > 1 and argv[1] == "install":
                self.install_names([x for x in argv[2:] if not x.startswith("-")])
            return mod.RunResult(0)
        if cmd == "dpkg":
            self.install_names([x for x in argv[2:] if x.endswith(".deb")]); return mod.RunResult(0)
        if cmd == "dpkg-query":
            return mod.RunResult(0, "install ok installed") if argv[-1] in self.packages else mod.RunResult(1)
        if cmd == "rpm":
            if argv[1] == "-q": return mod.RunResult(0, argv[-1]) if argv[-1] in self.packages else mod.RunResult(1)
            return mod.RunResult(0)
        if cmd in {"psql", "postgres"} and argv[1:] == ["--version"]:
            major = self.major if Path(argv[0]).name == "postgres" or "psql" in cmd else 16
            if cmd == "psql" and not argv[0].startswith(str(self.root)):
                major = self.major
            return mod.RunResult(0, f"{cmd} (PostgreSQL) {major}.5")
        if cmd == "psql":
            expr = argv[argv.index("-c") + 1]
            if expr == "SHOW config_file;":
                _, conf = self.create_pg()
                return mod.RunResult(0, str(conf) + "\n")
            if expr == "SHOW shared_preload_libraries;": return mod.RunResult(0, (self.preload_live if self.running else "") + "\n")
            if expr == "SHOW server_version_num;": return mod.RunResult(0, f"{self.major}0002\n")
            m = re.search(r"shared_preload_libraries = '(.*)'$", expr)
            if m:
                self.preload_pending = m.group(1).replace("''", "'")
                return mod.RunResult(0)
            return mod.RunResult(0)
        if cmd == "systemctl":
            action = argv[1]
            if action == "show": return mod.RunResult(0, "loaded\n")
            if action == "enable": self.enabled = True; return mod.RunResult(0)
            if action in {"start", "restart"}:
                self.running = True; self.preload_live = self.preload_pending; return mod.RunResult(0)
            return mod.RunResult(0)
        if cmd == "pg_isready": return mod.RunResult(0 if self.running else 2)
        if cmd in {"postgresql-16-setup", "postgresql-17-setup", "initdb"}:
            if cmd == "initdb" or (cmd.endswith("-setup") and argv[1] == "initdb"):
                data = Path(argv[argv.index("-D") + 1]) if "-D" in argv else self.root / f"var/lib/pgsql/{self.major}/data"
                data.mkdir(parents=True, exist_ok=True); (data / "PG_VERSION").write_text(f"{self.major}\n", encoding="utf-8")
                conf = data / "postgresql.conf"; conf.write_text("# fresh rpm config\n", encoding="utf-8")
            return mod.RunResult(0)
        return mod.RunResult(0)

    def commands(self, name):
        return [c for c in self.calls if Path(c[0]).name == name]


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "root"; (r / "etc").mkdir(parents=True); return r

def debian(root, name="ubuntu", codename="noble"):
    (root / "etc/os-release").write_text(f'ID={name}\nVERSION_ID="24.04"\nVERSION_CODENAME={codename}\n', encoding="utf-8")

def rpm(root, name="openEuler", version="24.03"):
    (root / "etc/os-release").write_text(f'ID={name}\nVERSION_ID="{version}"\n', encoding="utf-8")

def invoke(root, fake, *, env=None, extra=()):
    args = ["--root", str(root), "--wait-seconds", "1"]
    if env is not None: args += ["--env-file", str(env)]
    args += list(extra)
    return mod.main(args, runner=fake, euid=0)

@pytest.mark.parametrize("os_id,codename", [("ubuntu", "noble"), ("debian", "bookworm")])
def test_apt_fresh_online_signed_sources_and_preserves_preload(tmp_path, root, os_id, codename):
    debian(root, os_id, codename); fake = FakeRunner(root, preload="pg_stat_statements, auto_explain")
    env = tmp_path / "ndr.env"; env.write_text("NDR_ENV=production\n", encoding="utf-8")
    assert invoke(root, fake, env=env) == 0
    assert env.read_text(encoding="utf-8") == "NDR_ENV=production\n"  # helper never writes credentials/URL
    pg = (root / "etc/apt/sources.list.d/sulan-pgdg.list").read_text(encoding="utf-8")
    ts = (root / "etc/apt/sources.list.d/sulan-timescale.list").read_text(encoding="utf-8")
    root_posix = Path(root).as_posix()
    assert f"deb [signed-by={root_posix}/etc/apt/keyrings/sulan-pgdg.gpg] https://apt.postgresql.org/pub/repos/apt {codename}-pgdg main" in pg
    assert f"deb [signed-by={root_posix}/etc/apt/keyrings/sulan-timescale.gpg] https://packagecloud.io/timescale/timescaledb/{os_id}/ {codename} main" in ts
    assert "trusted=yes" not in pg + ts
    assert (root / "etc/apt/keyrings/sulan-pgdg.gpg").is_file() and (root / "etc/apt/keyrings/sulan-timescale.gpg").is_file()
    installs = [c for c in fake.commands("apt-get") if c[1] == "install"]
    assert any("postgresql-16" in c and "postgresql-client-16" in c and "timescaledb-2-postgresql-16" in c for c in installs)
    assert all("--allow-unauthenticated" not in c and "--nogpgcheck" not in c for c in fake.calls)
    assert fake.preload_live == "pg_stat_statements, auto_explain, timescaledb"
    assert fake.preload_pending == "pg_stat_statements, auto_explain, timescaledb"
    backups = list((root / "var/lib/postgresql/16/main").glob("postgresql.conf.sulan-backup-*"))
    assert len(backups) == 1 and backups[0].read_text(encoding="utf-8") == "# stub config\n"
    alters = [c for c in fake.commands("psql") if any("ALTER SYSTEM" in x for x in c)]
    assert len(alters) == 1 and "'pg_stat_statements, auto_explain, timescaledb'" in alters[0][-1]
    assert all("Ab/" not in " ".join(c) for c in fake.calls)  # no DB password involved
    assert fake.commands("systemctl") and fake.enabled

def test_preinstalled_complete_only_starts_and_does_not_touch_data(root):
    debian(root); fake = FakeRunner(root, packages={"postgresql-16","postgresql-client-16","timescaledb-2-postgresql-16"}, preload="auto_explain, timescaledb", running=False)
    _, conf = fake.create_pg(); data = conf.parent; (data / "PG_VERSION").write_text("16\n", encoding="utf-8"); (data / "keep.data").write_text("untouched", encoding="utf-8")
    assert invoke(root, fake) == 0
    assert fake.running and fake.enabled
    assert not fake.commands("apt-get") and not fake.commands("dpkg") and not fake.commands("initdb") and not fake.commands("postgresql-16-setup")
    assert not [c for c in fake.commands("systemctl") if c[1] == "restart"]
    assert not [c for c in fake.commands("psql") if any("ALTER SYSTEM" in x for x in c)]
    assert (data / "keep.data").read_text(encoding="utf-8") == "untouched"
    assert list(data.glob("postgresql.conf.sulan-backup-*")) == []

def test_preinstalled_pg16_missing_extension_installs_only_missing_package(root):
    debian(root); fake = FakeRunner(root, packages={"postgresql-16","postgresql-client-16"}, preload="pg_stat_statements", running=True)
    _, conf = fake.create_pg(); before = conf.read_bytes()
    assert invoke(root, fake) == 0
    installs = [c for c in fake.commands("apt-get") if c[1] == "install"]
    assert any("timescaledb-2-postgresql-16" in " ".join(c) for c in installs)
    assert not any("postgresql-16" in c or "postgresql-client-16" in c for c in installs)
    assert not fake.commands("initdb") and not fake.commands("postgresql-16-setup")
    assert fake.preload_live == "pg_stat_statements, timescaledb"
    assert len(list(conf.parent.glob("postgresql.conf.sulan-backup-*"))) == 1

def test_external_database_url_and_explicit_skip_never_install(root, tmp_path):
    debian(root); fake = FakeRunner(root)
    env = tmp_path / "ndr.env"; original = "NDR_DATABASE_URL=postgresql+psycopg://app:SecretOnlyInFile@db.example.test:6543/ndr\n"
    env.write_text(original, encoding="utf-8")
    assert invoke(root, fake, env=env) == 0
    assert env.read_text(encoding="utf-8") == original and fake.calls == []
    fresh = tmp_path / "fresh.env"; fresh.write_text("NDR_ENV=production\n", encoding="utf-8")
    assert invoke(root, fake, env=fresh, extra=["--skip-install"]) == 0
    assert fresh.read_text(encoding="utf-8") == "NDR_ENV=production\n" and fake.calls == []
    # Loopback non-default port is explicitly treated as an already-managed external endpoint.
    env.write_text("NDR_DATABASE_URL=postgresql+psycopg://app:x@localhost:6543/ndr\n", encoding="utf-8")
    assert invoke(root, fake, env=env) == 0 and fake.calls == []

@pytest.mark.parametrize("os_id,version,filename", [("openEuler","24.03","EL-9-x86_64"),("rocky","9.4","EL-9-x86_64"),("rocky","8.9","EL-8-x86_64")])
def test_rpm_online_uses_explicit_official_el_repo_and_initializes_only_new_server(root, os_id, version, filename):
    rpm(root, os_id, version); fake = FakeRunner(root, family="rpm", preload="pg_stat_statements")
    assert invoke(root, fake) == 0
    assert any("https://download.postgresql.org/pub/repos/yum/reporpms/"+filename+"/pgdg-redhat-repo-latest.noarch.rpm" in " ".join(c) for c in fake.calls if Path(c[0]).name == "curl")
    repo = (root / "etc/yum.repos.d/sulan-timescale.repo").read_text(encoding="utf-8")
    el = filename.split("-")[1]
    assert f"baseurl=https://packagecloud.io/timescale/timescaledb/el/{el}/$basearch" in repo
    assert "$releasever" not in repo and "repo_gpgcheck=1" in repo and "gpgcheck=1" in repo and "gpgkey=file://" in repo
    installs = [c for c in fake.commands("dnf") if c[1] == "install"]
    assert any(all(n in c for n in ["postgresql16-server","postgresql16","postgresql16-contrib","timescaledb-2-postgresql-16"]) for c in installs)
    assert any(Path(c[0]).name == "postgresql-16-setup" for c in fake.calls)
    assert (root / "var/lib/pgsql/16/data/PG_VERSION").read_text(encoding="utf-8").strip() == "16"
    assert fake.preload_live == "pg_stat_statements, timescaledb"
    assert len(list((root / "var/lib/pgsql/16/data").glob("postgresql.conf.sulan-backup-*"))) == 1

def test_openeuler_repo_failure_is_explicit_and_does_not_fake_success(root, capsys):
    rpm(root, "openEuler", "24.03"); fake = FakeRunner(root, family="rpm", fail="postgresql16-server")
    assert invoke(root, fake) == 1
    captured = capsys.readouterr(); text = captured.out + captured.err
    assert "POSTGRES_INSTALL_FAILED" in captured.err and "退出码 1" in captured.err and "Problem: nothing provides libexample.so.1" in captured.err
    for hint in ("--pg-offline-dir", "--mode docker", "--skip-postgres-install"): assert hint in captured.err
    assert not any(Path(c[0]).name in {"initdb","postgresql-16-setup"} for c in fake.calls)
    assert not fake.commands("systemctl") and not [c for c in fake.commands("psql") if any("ALTER SYSTEM" in x for x in c)]
    assert not (root / "var/lib/pgsql/16/data/PG_VERSION").exists()

def test_bad_repository_key_fingerprint_blocks_sources_and_install(root, capsys):
    debian(root); fake = FakeRunner(root, fpr={"timescale":"0"*40})
    assert invoke(root, fake) == 1
    err = capsys.readouterr().err
    assert "指纹不匹配" in err and mod.TIMESCALE_FPR in err and "00000000" in err
    assert not (root / "etc/apt/sources.list.d/sulan-timescale.list").exists()
    assert not [c for c in fake.commands("apt-get") if c[1] == "install" and any("postgresql-16" in y or "timescaledb" in y for y in c)]
    assert not fake.commands("systemctl")

def test_offline_debian_local_packages_only(root, tmp_path):
    debian(root); fake = FakeRunner(root); d = tmp_path / "debs"; d.mkdir()
    for n in ["postgresql-16_16.4.deb","postgresql-client-16_16.4.deb","libpq5_16.4.deb","timescaledb-2-postgresql-16_2.17.0.deb"]: (d/n).write_text("stub", encoding="utf-8")
    assert invoke(root, fake, extra=["--offline","--pg-offline-dir",str(d)]) == 0
    dpkg = [c for c in fake.calls if Path(c[0]).name == "dpkg"]
    assert len(dpkg) == 1 and dpkg[0][1] == "-i" and all(str(p) in dpkg[0] for p in sorted(d.iterdir()))
    assert not fake.commands("apt-get") and not fake.commands("curl") and not fake.commands("gpg")
    assert "timescaledb" in fake.preload_live

def test_offline_openeuler_local_rpms_only(root, tmp_path):
    rpm(root, "openEuler", "24.03"); fake = FakeRunner(root, family="rpm"); d = tmp_path / "rpms"; d.mkdir()
    for n in ["postgresql16-server-16.4-1.x86_64.rpm","postgresql16-16.4-1.x86_64.rpm","libpq5-16.4-1.x86_64.rpm","timescaledb-2-postgresql-16-2.17.0-1.x86_64.rpm"]: (d/n).write_text("stub", encoding="utf-8")
    assert invoke(root, fake, extra=["--offline","--pg-offline-dir",str(d)]) == 0
    installs = [c for c in fake.commands("dnf") if c[1] == "install"]
    assert len(installs) == 1 and "--disablerepo=*" in installs[0] and all(str(p) in installs[0] for p in sorted(d.iterdir()))
    assert not fake.commands("curl") and not fake.commands("gpg")
    assert not [c for c in fake.commands("rpm") if "--import" in c]
    assert "timescaledb" in fake.preload_live

@pytest.mark.parametrize("args", ["none", "empty", "incomplete"])
def test_offline_missing_or_incomplete_packages_fails_with_preparation_hint(root, tmp_path, capsys, args):
    debian(root); fake = FakeRunner(root)
    extra = ["--offline"]
    if args != "none":
        d = tmp_path / "debs"; d.mkdir()
        if args == "incomplete": (d / "postgresql-16_16.4.deb").write_text("stub", encoding="utf-8")
        extra += ["--pg-offline-dir", str(d)]
    assert invoke(root, fake, extra=extra) == 1
    err = capsys.readouterr().err
    assert "POSTGRES_INSTALL_FAILED" in err and ("--pg-offline-dir" in err or "缺少 postgresql-client-16" in err or "缺少 timescaledb-2-postgresql-16" in err or "没有 .deb" in err)
    assert not fake.commands("apt-get") and not fake.commands("dpkg") and not fake.commands("curl")

def test_non_root_fails_before_any_command(root, capsys):
    debian(root); fake = FakeRunner(root)
    assert mod.main(["--root", str(root)], runner=fake, euid=1000) == 1
    assert "需要 root" in capsys.readouterr().err and fake.calls == []

def test_old_pg_major_is_not_reused_or_downgraded_and_invalid_url_not_echoed(root, tmp_path, capsys):
    debian(root); fake = FakeRunner(root, major=15, packages={"postgresql-15"}); fake.major = 16; fake.create_pg(); fake.major = 15  # 目录可发现，版本输出为 15
    install = mod.Installer(root=root, runner=fake, euid=0, arch="x86_64")
    original = fake.run
    def low(argv, **kw):
        if argv and Path(argv[0]).name in {"psql", "postgres"} and argv[-1] == "--version":
            return mod.RunResult(0, Path(argv[0]).name + " (PostgreSQL) 15.7")
        return original(argv, **kw)
    fake.run = low
    with pytest.raises(mod.InstallError, match="不会降级"):
        install.run_all()
    assert not fake.commands("apt-get") and not fake.commands("systemctl") and not fake.commands("psql")
    env = tmp_path / "bad.env"; env.write_text("NDR_DATABASE_URL=mysql://app:VerySecretMarker@host/db\n", encoding="utf-8")
    fake.run = original
    assert invoke(root, fake, env=env) == 1
    out = capsys.readouterr()
    text = out.out + out.err
    assert "VerySecretMarker" not in text and "不会覆盖" in text and "mysql://" not in text
    assert not fake.commands("apt-get") and not fake.commands("psql")


def test_pure_helpers_keep_preload_and_classify_without_exposing_secret():
    assert mod.merge_preload("pg_stat_statements, auto_explain") == "pg_stat_statements, auto_explain, timescaledb"
    assert mod.merge_preload("timescaledb, pg_stat_statements, timescaledb") == "timescaledb, pg_stat_statements"
    assert mod.merge_preload("") == "timescaledb"
    assert mod.classify_db_url("") == "fresh"
    assert mod.classify_db_url("sqlite:///old.db") == "legacy"
    assert mod.classify_db_url("postgresql+psycopg://u:p@127.0.0.1:5432/db") == "local"
    assert mod.classify_db_url("postgresql+psycopg://u:p@[::1]:5432/db") == "local"
    assert mod.classify_db_url("postgresql+psycopg://u:p@10.2.0.9/db") == "external"
    assert mod.classify_db_url("postgresql+psycopg://u:p@127.0.0.1:6543/db") == "external"
    assert mod.classify_db_url("mysql://user:PAZWORDSECRET@db/x") == "invalid"


def test_installer_help_hooks_skip_flag_and_order():
    script = (SRC / "install.sh").read_text(encoding="utf-8")
    assert "--skip-postgres-install" in script and "--pg-offline-dir" in script
    assert script.count("prepare_postgres_packages()") == 1
    assert script.count("prepare_postgres_packages \"$REL_DIR\"") == 2
    fresh = script.index("init_env_file fresh")
    up = script.index("init_env_file upgrade")
    first_prepare = script.index("prepare_postgres_packages \"$REL_DIR\"")
    second_prepare = script.index("prepare_postgres_packages \"$REL_DIR\"", first_prepare + 1)
    prov1 = script.index("provision_database_native \"$REL_DIR\"", fresh)
    prov2 = script.index("provision_database_native \"$REL_DIR\"", up)
    assert fresh < first_prepare < prov1 and up < second_prepare < prov2
    assert "postgres_install.py migrate_sqlite_to_pg.py" in script
    assert 'python3 "$rel/deploy/postgres_setup.py" "${setup_args[@]}"' in script
    assert "--migrate-legacy-url" in script and script.index("sqlite://") < script.index("--migrate-legacy-url")
    assert "SKIP_DEPS" in script and "PG_INSTALL_SKIP=1" in script
    assert "禁止把口令" not in script  # no placeholder fake implementation
    helper = (DEPLOY / "postgres_install.py").read_text(encoding="utf-8")
    assert "/EL-{el}-{self.arch}/pgdg-redhat-repo-latest.noarch.rpm" in helper
    assert "--no-gpgcheck" not in helper and "--nogpgcheck" not in helper and "--allow-unauthenticated" not in helper

@pytest.mark.parametrize("family", ["apt", "rpm"])
def test_preinstalled_newer_major_16plus_is_reused_not_downgraded(root, family):
    if family == "apt": debian(root); unit = "postgresql"
    else: rpm(root, "openEuler", "24.03"); unit = "postgresql-17"
    fake = FakeRunner(root, family=family, major=17, packages={"timescaledb-2-postgresql-17"}, preload="auto_explain")
    _, conf = fake.create_pg(); (conf.parent / "PG_VERSION").write_text("17\n", encoding="utf-8")
    (conf.parent / "keep.data").write_text("untouched", encoding="utf-8")
    assert invoke(root, fake) == 0
    assert not fake.commands("apt-get") and not fake.commands("dpkg") and not fake.commands("dnf")
    assert not fake.commands("initdb") and not any("setup" in Path(c[0]).name and c[0].endswith("-setup") for c in fake.calls)
    assert any(unit in c for c in fake.commands("systemctl"))
    assert fake.preload_live == "auto_explain, timescaledb"
    assert len(list(conf.parent.glob("postgresql.conf.sulan-backup-*"))) == 1
    assert (conf.parent / "keep.data").read_text(encoding="utf-8") == "untouched"

def test_openeuler_metadata_failure_keeps_dependency_log_and_fallback_hints(root, capsys):
    rpm(root, "openEuler", "24.03"); fake = FakeRunner(root, family="rpm", fail="makecache")
    assert invoke(root, fake) == 1
    err = capsys.readouterr().err
    assert "POSTGRES_INSTALL_FAILED" in err and "退出码 1" in err
    assert "libexample.so.1" in err and "未预期错误" not in err
    for hint in ("--pg-offline-dir", "--mode docker", "--skip-postgres-install"): assert hint in err
    assert not fake.commands("systemctl") and not fake.commands("initdb")
    assert not (root / "var/lib/pgsql/16/data/PG_VERSION").exists()
