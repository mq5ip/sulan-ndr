#!/usr/bin/env python3
"""Install native PostgreSQL 16 + TimescaleDB packages before postgres_setup.py.

Offical repositories (verified design 2026-12-18):
- PGDG apt https://apt.postgresql.org/pub/repos/apt ; key ACCC4CF8.asc fingerprint
  B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8.
- PGDG RPM EL-9-<arch>/pgdg-redhat-repo-latest.noarch.rpm (openEuler 24.03 uses EL9 explicitly).
- TimescaleDB https://packagecloud.io/timescale/timescaledb/{debian,ubuntu}/<codename> main
  and /el/9/$basearch ; key gpgkey fingerprint
  1005FB68604CE9B8F6879CF759F18EDF47F24417. No unsigned repository is enabled.
This helper installs packages and manages preload/service only. postgres_setup.py creates
role/db/extension; app owns hypertables. It never writes NDR_DATABASE_URL or database passwords.
"""
from __future__ import annotations
import argparse, copy, os, platform, re, shlex, shutil, subprocess, sys, tempfile, time
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

PG_MAJOR=16
PGDG_FPR="B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"
TIMESCALE_FPR="1005FB68604CE9B8F6879CF759F18EDF47F24417"
PGDG_KEY="https://www.postgresql.org/media/keys/ACCC4CF8.asc"
TIMESCALE_KEY="https://packagecloud.io/timescale/timescaledb/gpgkey"
PGDG_APT="https://apt.postgresql.org/pub/repos/apt"
TIMESCALE_APT="https://packagecloud.io/timescale/timescaledb"
APT_IDS={"debian","ubuntu"}; RPM_IDS={"rhel","centos","rocky","almalinux","ol","openeuler"}
APT_EXT="timescaledb-2-postgresql-16"; RPM_EXT="timescaledb-2-postgresql-16"

class InstallError(RuntimeError): pass

@dataclass
class RunResult:
    rc:int; out:str=""; err:str=""

class Runner:
    def which(self,name): return shutil.which(name)
    def run(self,argv,*,env=None,timeout=900,input=None):
        p=subprocess.run(argv,env=env,input=input,text=True,encoding="utf-8",errors="replace",capture_output=True,timeout=timeout)
        return RunResult(p.returncode,p.stdout or "",p.stderr or "")
    def sleep(self,seconds): time.sleep(seconds)

def os_release(root:Path)->dict[str,str]:
    try: text=(root/"etc/os-release").read_text(encoding="utf-8")
    except OSError as e: raise InstallError("无法读取 /etc/os-release；无法识别发行版") from e
    values={}
    for line in text.splitlines():
        if "=" not in line or line.lstrip().startswith("#"): continue
        k,v=line.split("=",1)
        try:
            parts=shlex.split(v); v=parts[0] if parts else ""
        except ValueError: v=v.strip().strip("\"'")
        values[k.strip()]=v
    return values

def env_value(path:Path,key:str)->str:
    if not path or not path.is_file(): return ""
    try: lines=path.read_text(encoding="utf-8").splitlines()
    except (OSError,UnicodeError): return ""
    for line in lines:
        if re.match(r"^[ \t]*(?:export[ \t]+)?"+re.escape(key)+r"=",line):
            v=line.split("=",1)[1].strip()
            if len(v)>=2 and v[0]==v[-1] and v[0] in "\"'": v=v[1:-1]
            return v
    return ""

def classify_db_url(value:str)->str:
    """fresh | local | external | invalid — never print this value (may contain a password)."""
    if not value: return "fresh"
    try: p=urlsplit(value)
    except ValueError: return "invalid"
    if p.scheme in {"sqlite","sqlite+pysqlite"} or value.startswith("sqlite://"): return "legacy"
    if p.scheme!="postgresql+psycopg": return "invalid"
    host=(p.hostname or "").lower()
    if host not in {"127.0.0.1","localhost","::1"}: return "external"
    try: port=p.port or 5432
    except ValueError: return "invalid"
    return "local" if port==5432 else "external"

def preload_tokens(value:str)->list[str]:
    return [x.strip().strip('"').lower() for x in value.split(",") if x.strip().strip('"')]

def merge_preload(value:str)->str:
    out=[]
    for x in preload_tokens(value)+["timescaledb"]:
        if x not in out: out.append(x)
    return ", ".join(out)

class Installer:
    def __init__(self,*,root="/",offline=False,offline_dir="",env_file="",skip_install=False,runner=None,arch=None,euid=None,wait_seconds=30):
        self.root=Path(root).resolve(); self.offline=bool(offline)
        self.offline_dir=Path(offline_dir).resolve() if offline_dir else None
        self.env_file=Path(env_file) if env_file else None
        self.skip_install=bool(skip_install); self.r=runner or Runner()
        self.arch={"amd64":"x86_64","arm64":"aarch64","aarch64":"aarch64","x86_64":"x86_64"}.get(str(arch or platform.machine()).lower(),str(arch or platform.machine()).lower())
        self.euid=getattr(os,"geteuid",lambda:1)() if euid is None else euid
        self.wait_seconds=max(1,int(wait_seconds)); self.family=""; self.os_id=""; self.codename=""
        self.packages_changed=False; self.installed_server_now=False; self.unit=""; self.ext_pkg=""

    def say(self,msg): print("[postgres_install] "+msg,flush=True)
    def fail(self,msg): raise InstallError(msg)
    def tail(self,text,n=20): return "\n".join((text or "").strip().splitlines()[-n:])[:4000]
    def tool(self,name):
        found=self.r.which(name)
        if not found: self.fail(f"缺少命令 {name}；请检查系统依赖或使用 --pg-offline-dir/--skip-postgres-install")
        return found
    def run(self,argv,*,what="",env=None,timeout=900,quiet=False):
        shown=" ".join(str(x) for x in argv)
        if not quiet: self.say("执行: "+shown)
        try: res=self.r.run([str(x) for x in argv],env=env,timeout=timeout)
        except (OSError,subprocess.TimeoutExpired) as exc: self.fail(f"{what or argv[0]} 无法启动或超时: {type(exc).__name__}")
        if res.rc!=0:
            if res.out.strip(): print(self.tail(res.out),flush=True)
            if res.err.strip(): print(self.tail(res.err),file=sys.stderr,flush=True)
            self.fail(f"{what or shown} 失败（退出码 {res.rc}）；请查看上方命令输出及系统日志")
        return res

    def detect_distro(self):
        info=os_release(self.root); self.os_id=info.get("ID","").lower(); self.codename=info.get("VERSION_CODENAME") or info.get("UBUNTU_CODENAME") or ""
        if self.os_id in APT_IDS: self.family="apt"
        elif self.os_id in RPM_IDS: self.family="rpm"
        else: self.fail("不支持的发行版 ID="+(self.os_id or "unknown")+"；请提供 --pg-offline-dir 本地包、--mode docker 或外部库并 --skip-postgres-install")
        if self.arch not in {"x86_64","aarch64"}: self.fail("自动安装仅支持 x86_64/aarch64，当前 "+self.arch)
        return info

    def known_bins(self):
        found=[self.root/"usr/lib/postgresql/16/bin",self.root/"usr/pgsql-16/bin"]
        # Debian 使用 usr/lib/postgresql/<major>/bin，PGDG RPM 使用 usr/pgsql-<major>/bin。
        # 支持已预装的更高主版本，绝不把 >=16 误判成“没有数据库”再去装 16。
        for pattern, rx in (("usr/lib/postgresql/*/bin", r"^usr/lib/postgresql/(\d+)/bin$"), ("usr/pgsql-*/bin", r"^usr/pgsql-(\d+)/bin$")):
            for cand in sorted(self.root.glob(pattern)):
                rel=cand.relative_to(self.root).as_posix()
                m=re.fullmatch(rx,rel)
                if m and int(m.group(1))>=PG_MAJOR and cand.is_dir() and cand not in found: found.append(cand)
        return found

    def discover(self):
        psql=None
        for cand in self.known_bins():
            if (cand/"psql").is_file(): psql=str(cand/"psql"); break
        if not psql: psql=self.r.which("psql")
        postgres=None
        if psql and Path(psql).with_name("postgres").is_file(): postgres=str(Path(psql).with_name("postgres"))
        if not postgres:
            for cand in self.known_bins():
                if (cand/"postgres").is_file(): postgres=str(cand/"postgres"); break
        if not psql and not postgres: return None
        if not psql or not postgres: self.fail("只检测到 PostgreSQL 部分二进制，安装不完整；请检查包管理器状态")
        r=self.run([psql,"--version"],what="读取 PostgreSQL 客户端版本",quiet=True)
        m=re.search(r"(\d+)(?:\.\d+)?",r.out); major=int(m.group(1)) if m else 0
        rs=self.run([postgres,"--version"],what="读取 PostgreSQL 服务端版本",quiet=True)
        ms=re.search(r"(\d+)(?:\.\d+)?",rs.out); smajor=int(ms.group(1)) if ms else 0
        major=smajor or major
        if not major: self.fail("无法识别 PostgreSQL 版本；请检查安装")
        if major<PG_MAJOR: self.fail(f"已有 PostgreSQL {major}，不会降级/覆盖；需要 >=16，请使用 --pg-offline-dir、--mode docker 或外部兼容数据库（--skip-postgres-install）")
        return {"psql":psql,"postgres":postgres,"major":major,"bindir":str(Path(psql).parent)}

    def package_installed(self,name):
        if self.family=="apt":
            res=self.r.run([self.tool("dpkg-query"),"-W","-f=${Status}",name],timeout=60)
            return res.rc==0 and "install ok installed" in res.out
        res=self.r.run([self.tool("rpm"),"-q",name],timeout=60)
        return res.rc==0 and bool(res.out.strip())

    def _write(self,path:Path,text:str,mode=0o644):
        path.parent.mkdir(parents=True,exist_ok=True); tmp=path.with_name(path.name+".sulan-tmp-"+str(os.getpid()))
        fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,mode)
        with os.fdopen(fd,"w",encoding="utf-8",newline="\n") as f: f.write(text); f.flush(); os.fsync(f.fileno())
        os.replace(tmp,path); os.chmod(path,mode)

    def fetch_key(self,url:str,dest:Path,expected_fpr:str):
        curl=self.tool("curl"); gpg=self.tool("gpg")
        self.run([curl,"--fail","--show-error","--location","--proto","=https","--tlsv1.2","--retry","2","--connect-timeout","20","--output",str(dest),url],what="下载官方仓库签名公钥")
        if not dest.is_file() or dest.stat().st_size==0: self.fail("下载的仓库公钥为空")
        res=self.run([gpg,"--show-keys","--with-colons",str(dest)],what="校验官方仓库公钥指纹",quiet=True)
        fpr=""; after_pub=False
        for line in res.out.splitlines():
            cols=line.split(":")
            if cols and cols[0]=="pub": after_pub=True
            elif after_pub and cols and cols[0]=="fpr": fpr=cols[9].upper(); break
        if fpr!=expected_fpr: self.fail(f"仓库 GPG 公钥指纹不匹配（期望 {expected_fpr}，实际 {fpr or '未找到'}）；拒绝启用软件源")

    def apt_sources(self,env):
        if self.os_id not in APT_IDS or not self.codename:
            self.fail("缺少 Debian/Ubuntu 官方 ID 或 VERSION_CODENAME；无法定位 PGDG/packagecloud 源，请提供离线包或跳过")
        aptdir=self.root/"etc/apt"; keydir=aptdir/"keyrings"; keydir.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="ndr-pg-key-") as td:
            for stem,url,fpr in (("sulan-pgdg",PGDG_KEY,PGDG_FPR),("sulan-timescale",TIMESCALE_KEY,TIMESCALE_FPR)):
                asc=Path(td)/(stem+".asc"); self.fetch_key(url,asc,fpr)
                self.run([self.tool("gpg"),"--batch","--yes","--dearmor","--output",str(keydir/(stem+".gpg")),str(asc)],what="导入仓库公钥（signed-by）",env=env)
        src=aptdir/"sources.list.d"
        self._write(src/"sulan-pgdg.list",f"deb [signed-by={keydir.as_posix()}/sulan-pgdg.gpg] {PGDG_APT} {self.codename}-pgdg main\n")
        self._write(src/"sulan-timescale.list",f"deb [signed-by={keydir.as_posix()}/sulan-timescale.gpg] {TIMESCALE_APT}/{self.os_id}/ {self.codename} main\n")

    def rpm_sources(self,env,info):
        el=9
        if self.os_id!="openeuler":
            major=str(info.get("VERSION_ID","")).split(".")[0]
            if major not in {"8","9"}: self.fail(f"RPM 自动仓库仅配置 EL8/EL9；{self.os_id} {major or '未知'} 请用 --pg-offline-dir 或 --mode docker")
            el=int(major)
        dnf=self.tool("dnf") if self.r.which("dnf") else self.tool("yum"); rpm=self.tool("rpm")
        pg_url=f"https://download.postgresql.org/pub/repos/yum/reporpms/EL-{el}-{self.arch}/pgdg-redhat-repo-latest.noarch.rpm"
        with tempfile.TemporaryDirectory(prefix="ndr-pg-rpm-") as td:
            tmp=Path(td); repo_rpm=tmp/"pgdg-redhat-repo.rpm"; ts_key=tmp/"timescale.asc"
            self.run([self.tool("curl"),"--fail","--show-error","--location","--proto","=https","--tlsv1.2","--retry","2","--connect-timeout","20","--output",str(repo_rpm),pg_url],what="下载 PGDG RPM 仓库配置包")
            self.run([dnf,"install","-y",str(repo_rpm)],what="安装 PGDG EL 仓库配置",env=env)
            self.fetch_key(TIMESCALE_KEY,ts_key,TIMESCALE_FPR)
            self.run([rpm,"--import",str(ts_key)],what="导入 TimescaleDB RPM 公钥")
            self._write(self.root/"etc/pki/rpm-gpg/RPM-GPG-KEY-sulan-timescale",ts_key.read_text(encoding="utf-8"))
        key_path=self.root/"etc/pki/rpm-gpg/RPM-GPG-KEY-sulan-timescale"
        repo=("[timescale_timescaledb]\nname=timescale_timescaledb\nbaseurl=https://packagecloud.io/timescale/timescaledb/el/"+str(el)+"/$basearch\n"+"repo_gpgcheck=1\ngpgcheck=1\nenabled=1\ngpgkey=file://"+key_path.as_posix()+"\nsslverify=1\nmetadata_expire=300\n")
        self._write(self.root/"etc/yum.repos.d/sulan-timescale.repo",repo)
        self.run([dnf,"makecache"],what="刷新 PGDG/TimescaleDB RPM 元数据",env=env)
        return dnf

    def install_packages(self,distro,need_pg,need_ext):
        if self.family=="apt":
            pkgs=(["postgresql-16","postgresql-client-16"] if need_pg else [])+([self.ext_pkg] if need_ext else [])
        else:
            pkgs=(["postgresql16-server","postgresql16","postgresql16-contrib"] if need_pg else [])+([self.ext_pkg] if need_ext else [])
        if not pkgs: return
        if self.offline:
            if not self.offline_dir or not self.offline_dir.is_dir(): self.fail("离线模式缺少 --pg-offline-dir 本地 PostgreSQL/TimescaleDB 包目录；请在联网同发行版/同架构主机准备完整依赖（apt-get download / dnf download --resolve）后复制到本机并重试，或 --mode docker / 外部数据库")
            suffix=".deb" if self.family=="apt" else ".rpm"
            entries=sorted(p for p in self.offline_dir.iterdir() if p.is_file() and p.name.endswith(suffix) and not p.is_symlink()); names=[p.name for p in entries]
            if not entries: self.fail(f"--pg-offline-dir 目录没有 {suffix} 文件: {self.offline_dir}")
            if self.family=="apt":
                if need_pg and not any(n.startswith("postgresql-16_") for n in names): self.fail("离线 DEB 目录缺少 postgresql-16 服务端包")
                if need_pg and not any(n.startswith("postgresql-client-16_") for n in names): self.fail("离线 DEB 目录缺少 postgresql-client-16 包")
                if need_ext and not any(n.startswith(self.ext_pkg+"_") for n in names): self.fail(f"离线 DEB 目录缺少 {self.ext_pkg} 包")
                self.run([self.tool("dpkg"),"-i"]+[str(p) for p in entries],what="仅本地安装 PostgreSQL/TimescaleDB DEB（不联网）",timeout=1800)
            else:
                if need_pg and not any(n.startswith("postgresql16-server-") for n in names): self.fail("离线 RPM 目录缺少 postgresql16-server 包")
                if need_ext and not any(n.startswith(self.ext_pkg+"-") for n in names): self.fail(f"离线 RPM 目录缺少 {self.ext_pkg} 包")
                dnf=self.tool("dnf") if self.r.which("dnf") else self.tool("yum")
                self.run([dnf,"install","-y","--disablerepo=*"]+[str(p) for p in entries],what="仅本地安装 PostgreSQL/TimescaleDB RPM（不联网）",timeout=1800,env=copy.copy(os.environ))
            self.packages_changed=True
            if need_pg: self.installed_server_now=True
            return
        if self.family=="apt":
            apt=self.tool("apt-get"); env=copy.copy(os.environ); env["DEBIAN_FRONTEND"]="noninteractive"
            self.run([apt,"update"],what="apt-get update",env=env)
            self.run([apt,"install","-y","ca-certificates","curl","gnupg","lsb-release"],what="安装仓库必需工具",env=env)
            self.apt_sources(env)
            self.run([apt,"update"],what="刷新 PGDG/TimescaleDB apt 元数据",env=env)
            self.run([apt,"install","-y"]+pkgs,what="安装 PostgreSQL 16 与 TimescaleDB",env=env,timeout=1800)
        else:
            info=os_release(self.root); dnf=self.rpm_sources(copy.copy(os.environ),info)
            self.run([dnf,"install","-y"]+pkgs,what=f"安装 PostgreSQL 16 与 {self.ext_pkg}（官方 EL 源）",timeout=1800,env=copy.copy(os.environ))
        self.packages_changed=True
        if need_pg: self.installed_server_now=True

    def rpm_paths(self,distro):
        bindir=Path(distro["bindir"])
        try: rel=bindir.relative_to(self.root).as_posix()
        except ValueError: rel=""
        m=re.fullmatch(r"usr/pgsql-(\d+)/bin",rel)
        if m: return bindir,self.root/f"var/lib/pgsql/{m.group(1)}/data",f"postgresql-{m.group(1)}"
        return bindir,self.root/"var/lib/pgsql/data","postgresql"

    def as_postgres(self,argv):
        return [self.tool("runuser"),"-u","postgres","--"]+[str(x) for x in argv]

    def ensure_initialized(self,distro):
        if self.family!="apt":
            bindir,data,_=self.rpm_paths(distro); vf=data/"PG_VERSION"
            if vf.is_file():
                try: old=vf.read_text(encoding="utf-8").strip()
                except OSError: old=""
                if old and old!=str(distro["major"]): self.fail(f"已有数据目录 PG_VERSION={old} 与检测到的 PostgreSQL {distro['major']} 不一致，不会覆盖或修改；请检查集群或使用外部库")
                return
            if not self.installed_server_now: self.fail(f"检测到预装 PostgreSQL {distro['major']} 但未发现已初始化数据目录（{data}）；不会对预装实例 initdb，请启动既有集群或 --skip-postgres-install")
            helper=bindir/f"postgresql-{distro['major']}-setup"
            if helper.is_file(): self.run(self.as_postgres([str(helper),"initdb"]),what=f"初始化本次新装 PostgreSQL {distro['major']} 数据目录"); return
            initdb=bindir/"initdb"
            if not initdb.is_file(): self.fail(f"未找到 postgresql-{distro['major']}-setup/initdb，无法初始化新安装 PostgreSQL {distro['major']}")
            data.parent.mkdir(parents=True,exist_ok=True)
            self.run(self.as_postgres([str(initdb),"-D",str(data)]),what="初始化本次新装 PostgreSQL16 数据目录")

    def choose_service(self,distro,info):
        systemctl=self.tool("systemctl")
        if self.family=="apt": return "postgresql"
        candidates=[]
        for u in [self.rpm_paths(distro)[2],"postgresql-16","postgresql"]:
            if u not in candidates: candidates.append(u)
        for unit in candidates:
            res=self.r.run([systemctl,"show","-p","LoadState","--value",unit],timeout=30)
            if res.rc==0 and res.out.strip()=="loaded": return unit
        return self.rpm_paths(distro)[2]

    def wait_ready(self,bindir,timeout=None):
        cand=Path(bindir)/"pg_isready"; ready=str(cand) if cand.is_file() else (self.r.which("pg_isready") or str(cand))
        deadline=time.monotonic()+max(1,int(timeout or self.wait_seconds))
        while True:
            res=self.r.run([ready,"-q"],timeout=15)
            if res.rc==0: return
            if time.monotonic()>=deadline: self.fail(f"等待 pg_isready 超时；请检查 systemctl status {self.unit} 与 journalctl -u {self.unit}")
            self.r.sleep(1)

    def configure_and_start(self,distro,info):
        systemctl=self.tool("systemctl"); self.unit=self.choose_service(distro,info)
        self.run([systemctl,"enable",self.unit],what="启用数据库服务 "+self.unit)
        self.run([systemctl,"start",self.unit],what="启动数据库服务 "+self.unit)
        self.wait_ready(distro["bindir"],min(self.wait_seconds,15))
        def show(expr):
            return self.run(self.as_postgres([distro["psql"],"-X","-A","-t","-q","-d","postgres","-c",expr]),what="查询 PostgreSQL 运行配置",quiet=True).out.strip()
        sv=show("SHOW server_version_num;")
        if not sv.isdigit() or int(sv)<160000: self.fail("当前运行数据库不是 PostgreSQL16+（不会覆盖既有旧集群）；请使用独立 PG16 实例或外部库")
        config=show("SHOW config_file;")
        if not config or not Path(config).is_file(): self.fail("无法定位 postgresql.conf；请检查 postgres 用户 peer 访问与数据库日志")
        current=show("SHOW shared_preload_libraries;"); changed_preload=False
        if "timescaledb" not in preload_tokens(current):
            backup=Path(config).with_name(Path(config).name+".sulan-backup-"+time.strftime("%Y%m%dT%H%M%SZ",time.gmtime()))
            try: shutil.copy2(config,backup)
            except OSError as exc: self.fail(f"备份 postgresql.conf 失败（{type(exc).__name__}）；未修改配置")
            self.say("已备份数据库配置: "+str(backup))
            merged=merge_preload(current).replace("'","''")
            self.run(self.as_postgres([distro["psql"],"-X","-v","ON_ERROR_STOP=1","-q","-d","postgres","-c","ALTER SYSTEM SET shared_preload_libraries = '"+merged+"'"]),what="保留原项并追加 timescaledb（ALTER SYSTEM）",quiet=True)
            changed_preload=True
        if changed_preload or self.packages_changed:
            self.run([systemctl,"restart",self.unit],what="重启 "+self.unit+" 加载 timescaledb 预加载")
            self.wait_ready(distro["bindir"])
        final=show("SHOW shared_preload_libraries;")
        if "timescaledb" not in preload_tokens(final): self.fail("启动后 shared_preload_libraries 未包含 timescaledb；请查看 postgresql 日志及 systemctl status "+self.unit)
        self.say("检测到运行中的 PostgreSQL16+ 且 shared_preload_libraries 包含 timescaledb")

    def run_all(self):
        if self.euid!=0: self.fail("需要 root 权限自动安装/配置 PostgreSQL 与 TimescaleDB（请使用 sudo）")
        if not self.root.is_dir(): self.fail("根目录不存在")
        value=env_value(self.env_file,"NDR_DATABASE_URL") if self.env_file else ""
        target=classify_db_url(value)
        if target=="invalid": self.fail("已有 NDR_DATABASE_URL 不是有效的 postgresql+psycopg:// 地址；不会覆盖，请由管理员修正")
        if target=="external": self.say("已有 NDR_DATABASE_URL 指向外部主机/非默认5432端口；跳过本机自动安装，不改连接串与口令"); return 0
        if target=="legacy": self.say("检测到旧本地 SQLite NDR_DATABASE_URL；准备 PostgreSQL16 供后续数据迁移（本辅助脚本不改 URL）")
        if self.skip_install: self.say("按 --skip-postgres-install 跳过本机自动安装；后续 postgres_setup.py 仍校验数据库"); return 0
        info=self.detect_distro(); self.say(f"发行版 ID={self.os_id} 架构 {self.arch}；数据库目标={target}")
        distro=self.discover(); need_pg=distro is None or distro["major"]<PG_MAJOR
        existing_major=distro["major"] if distro is not None else PG_MAJOR
        self.ext_pkg=f"timescaledb-2-postgresql-{existing_major}"
        ext=self.ext_pkg
        need_ext=not self.package_installed(ext)
        if need_pg: self.say("未检测到 PostgreSQL>=16；自动安装 PostgreSQL16")
        if need_ext: self.say(f"未检测到可用 {ext} 扩展包；仅补装缺失扩展")
        if not need_pg and not need_ext: self.say(f"已预装 PostgreSQL {existing_major} 与 {ext}；只检查并补齐预加载/服务，不重建数据目录")
        try: self.install_packages(distro,need_pg,need_ext)
        except InstallError as exc:
            self.fail(str(exc)+"；可改用 --pg-offline-dir 本地 DEB/RPM 包目录（需同发行版/架构的完整依赖）、--mode docker（内置 timescaledb 镜像）或预装 PostgreSQL16+TimescaleDB 后 --skip-postgres-install")
        distro=self.discover()
        if distro is None or distro["major"]<PG_MAJOR: self.fail("安装后仍未检测到 PostgreSQL>=16；请检查包输出及 /usr/lib/postgresql/<major>/bin、/usr/pgsql-<major>/bin")
        self.ensure_initialized(distro)
        if not self.package_installed(ext): self.fail(f"PostgreSQL {distro['major']} 已存在，但 {ext} 未检测到；请查看包输出，或使用 --pg-offline-dir/--mode docker")
        self.configure_and_start(distro,info)
        self.say("软件与预加载准备完成；下一步由 postgres_setup.py 创建库/角色/扩展，应用负责 hypertable")
        return 0

def main(argv=None,*,runner=None,euid=None):
    p=argparse.ArgumentParser(description="Native PostgreSQL16+TimescaleDB package/preload installer (never writes DB credentials)")
    p.add_argument("--root",default="/",help="仅测试/排障：根目录")
    p.add_argument("--offline",action="store_true"); p.add_argument("--pg-offline-dir",default="")
    p.add_argument("--env-file",default="",help="只读识别外部 NDR_DATABASE_URL；不修改文件")
    p.add_argument("--skip-install",action="store_true",help="跳过本机自动安装（外部/预装库）")
    p.add_argument("--wait-seconds",type=int,default=30)
    a=p.parse_args(argv)
    try:
        return Installer(root=a.root,offline=a.offline,offline_dir=a.pg_offline_dir,env_file=a.env_file,skip_install=a.skip_install,runner=runner,euid=euid,wait_seconds=a.wait_seconds).run_all()
    except InstallError as exc:
        print("POSTGRES_INSTALL_FAILED: "+str(exc),file=sys.stderr,flush=True); return 1
    except Exception as exc:
        print("POSTGRES_INSTALL_FAILED: 未预期错误 "+type(exc).__name__,file=sys.stderr,flush=True); return 1

if __name__=="__main__": raise SystemExit(main())
