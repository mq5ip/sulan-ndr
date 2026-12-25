# 溯澜 NDR 部署文档（DEPLOYMENT）

> **PostgreSQL/TimescaleDB 改造优先提示（2026-12-18）**：当前原生安装/升级会自动尝试准备 PostgreSQL 16 + TimescaleDB（官方 PGDG/Timescale 源；尊重外部 URL、复用预装高版本、不降级）；也可用 `--pg-offline-dir` 完整本地包、`--mode docker` 或预装后 `--skip-postgres-install`。本文旧 SQLite/36-wheel/无数据库 compose 段落仅作历史记录，可能尚未逐句改写。新契约、日志排障与证据见 [POSTGRESQL_DEPLOYMENT.md](POSTGRESQL_DEPLOYMENT.md)、39-wheel 清单见 `deploy/wheelhouse/README.md`。自动安装只在假命令状态机验证，openEuler EL9 包依赖与真实 Linux 全链路未实测。

> 适用范围：openEuler 24.03 LTS（仅 x86_64；v2.0.1 起移除 aarch64 支持与发布包），支持 **native（systemd，默认）** 与 **docker（compose）** 两种模式，以及 **在线（dnf/pip）** 与 **离线（manylinux wheelhouse / 离线包 / 镜像 tar）** 两种交付方式。
> 所有部署动作的唯一入口是 `install.sh`（源码仓库中为 `src/install.sh`，发布 ZIP 解压后位于包顶层）；安装完成后生成 `ndrctl` 包装命令（默认 `/usr/local/bin/ndrctl`）做日常运维。正式发布物为 3 个 ZIP（x86_64 中心包、x86_64 `offline-all`、x86_64 探针包）与 `SHA256SUMS`、`update-manifest.json`、`.sig`（共 6 个资产），另附中文手册 `manuals/`。

## 1. 交付物与脚本

| 路径 | 说明 |
|---|---|
| `install.sh` | 一键部署入口：`install / upgrade / uninstall / status / restart / backup / restore / doctor`；`--bundle` 接受目录、`.zip` 或 `.tar.gz` 并做校验与安全解压 |
| `VERSION` | 当前版本号（`1.0.0`） |
| `deploy/lib/common.sh` | 安装公共函数库（日志、环境文件、JSON、健康检查、前端版本注入、`ndrctl` 生成） |
| `deploy/systemd/sulan-ndr.service.in` | systemd 单元模板（路径/端口/用户占位符替换） |
| `deploy/Dockerfile`、`docker-compose.yml`、`docker-compose.host.yml`、`docker-entrypoint.sh` | Docker 模式（bridge / host 网络） |
| `deploy/wheelhouse/x86_64/` | CPython 3.11 Linux manylinux2014（glibc>=2.17）离线 wheel（仅 x86_64；含 `websockets==15.0.1`、`cryptography==51.0.1`/`cffi`/`pycparser`、`requests` 传递依赖等），附 `MANIFEST.txt` / `SHA256SUMS` 与 `verify_wheelhouse.py` 双向精确校验（lock 固定版本必须在 wheelhouse 存在对应 wheel）；aarch64 目录已移除 |
| `deploy/backup.py`、`migrate.py`、`healthcheck.py` | SQLite 在线热备与校验、数据库兼容迁移、健康检查 |
| `deploy/certs/` | TLS 证书目录（运行时生成自签证书，不入库；`README.md` 说明替换 CA 证书） |
| `deploy/probe/` | 分布式探针独立发布包内容与一键安装器：`install-probe.sh`、`probe_entry.py`、`run_probe.sh`、systemd 单元模板、`probe.env.example`、`README.md` 与双探针离线演示（见 `deploy/probe/README.md`） |
| `scripts/build-release.sh` | 构建中心发布包（默认输出仓库根 `releases/`，仅 x86_64）：`sulan-ndr-<ver>-linux-x86_64.zip`、合并离线包 `sulan-ndr-<ver>-offline-all.zip`（含 `probe/` 子目录内的 x86_64 探针 ZIP）、`SHA256SUMS`；同时调用 `scripts/build-probe-release.sh` 生成 `sulan-probe-<ver>-linux-x86_64.zip`；暂存与 ZIP 均做敏感扫描/零 pyc/零旧品牌断言 |
| `scripts/build-probe-release.sh` | 构建独立探针发布 ZIP `sulan-probe-<ver>-linux-x86_64.zip`（探针与所需 `backend/app` 代码、离线 `wheelhouse/x86_64`、`install-probe.sh`、`RELEASE.json`、`README.md`；零字节码/零旧品牌） |
| `scripts/release_zip.py` | 发布 ZIP 辅助工具（`list` 查看包明细等；供构建与验收脚本使用） |
| `manuals/` | 中文用户手册（产品介绍、安装部署手册、操作手册、API 文档）；随发布 ZIP 提供 |
| `scripts/build-wheelhouse.sh` | 按架构重新下载/校验 Linux wheel |
| `scripts/start-windows.bat` / `stop-windows.bat` | Windows 开发/演示启动（非生产部署） |
| `deploy/tests/verify_deploy.sh` | 部署脚本隔离模拟验证（Windows/MSYS 与 Linux 均可运行，不连接真实 systemd/docker） |

## 2. 环境要求

- 操作系统：openEuler 24.03 LTS（其他系统需 `--force`，且未验证）。
- 权限：root（写入 `/opt/sulan-ndr`、`/etc/systemd/system`、安装系统包）。
- Python：离线安装要求目标机 `python3` 为 **3.11**（openEuler 24.03 自带 3.11.6）；在线安装要求 `>= 3.11`。
- 系统依赖（在线模式自动通过 `dnf`/`yum` 安装；`--skip-deps` 可跳过）：`python3`、`python3-pip`、`python3-devel`、`gcc`、`openssl`、`tar`、`curl`（对应 openEuler 24.03 包名；`install_dependencies` 实际安装清单即这 7 个包）。`systemd` 与 `systemctl` 为 openEuler 24.03 默认预装，脚本不再重复安装并在缺失时回退/skip；Docker 模式另需 `docker-engine` 与 `docker-compose-plugin`（或 `docker compose`），脚本不自动安装，缺失时输出 openEuler 安装指引。升级时若 `system_deps_ready` 检查到上述命令、pip 与 Python.h 均就绪，将跳过 dnf/yum 以缩短升级时间。
- 端口：`9443/tcp`（HTTPS 控制台与 API，`--port` 可改）；`5514/udp` 与 `5514/tcp`（日志 Syslog 监听，compose 可用 `NDR_SYSLOG_PORT` 映射，生产可映射到 514）。HTTP 8000 仅供本机开发，不对外监听。
- 防火墙：`install.sh` **不修改** firewalld/iptables；如 openEuler 启用了 firewalld，请在安装后放行端口：`firewall-cmd --permanent --add-port=9443/tcp --add-port=5514/udp --add-port=5514/tcp && firewall-cmd --reload`（仅按需开放；旁路采集网口无需对外端口）。仅在本机访问时可保持默认拒绝。
- 网络：在线安装需要访问 dnf 源与 PyPI（或内网镜像）；离线安装全程不访问网络。

## 3. 快速开始

### 3.1 原生模式在线安装

```bash
sudo bash install.sh install --yes
# 或指定端口/密码/安装目录
sudo bash install.sh install --port 9443 --admin-password 'ChangeMe@2026' --install-dir /opt/sulan-ndr --yes
```

### 3.2 原生模式离线安装（推荐生产使用离线 ZIP）

```bash
# 校验离线包完整性（在解压/安装前执行；Windows 用 Get-FileHash -Algorithm SHA256 或 certutil -hashfile <文件> SHA256 对照）
sha256sum -c SHA256SUMS
# 可选：先解压（最小化 openEuler 可能没有 unzip，用 python3 内置 zipfile；有 unzip 也可 unzip <zip>）
python3 -m zipfile -e sulan-ndr-1.0.0-offline-all.zip .
cd sulan-ndr-1.0.0
sudo bash install.sh install --offline --yes
# 或不解压，直接让 install.sh 安全解压安装（offline-all 含 x86_64 wheelhouse；仅支持 x86_64 主机）
sudo bash install.sh install --offline --bundle sulan-ndr-1.0.0-offline-all.zip --yes
```

- 离线 ZIP 顶层目录为 `sulan-ndr-1.0.0/`，含 `install.sh`、`VERSION`、`RELEASE.json`、`README.md`、`backend/`、`frontend/dist/`、`deploy/`、`scripts/`、`docs/`、`manuals/`；`offline-all` 另含 `probe/` 下的 x86_64 探针 ZIP（v2.0.1 起仅支持 x86_64）。
- 目标机若缺少 `unzip`，统一使用 `python3 -m zipfile -e <zip> .`（openEuler Python 3.11 自带）或直接 `--bundle <zip>`；详见 [`manuals/安装部署手册.md`](../../manuals/安装部署手册.md)（源码仓库根目录）。

### 3.3 Docker 模式

```bash
sudo bash install.sh install --mode docker --yes
# 可选：host 网络模式（旁路实时采集需要 NET_RAW/NET_ADMIN，直接占用主机 9443/5514）
sudo NDR_DOCKER_NETWORK=host bash install.sh install --mode docker --yes
```

安装完成后：

- 控制台地址：`https://<主机IP>:9443/`（自签证书，浏览器需信任或继续访问）。
- 初始管理员：`admin`。初始密码随机生成，仅保存在 `<安装目录>/ndr.env` 的 `NDR_INITIAL_ADMIN_PASSWORD`（文件权限 600，安装输出不明文回显）；若手工部署未设置该环境变量，服务首次启动时随机生成强口令并写入 `<data_dir>/initial_admin_password.txt`（权限 0600，日志仅打印文件路径，不打印口令），首次改密成功后该文件自动删除。**首次登录强制改密**。
- 安装输出包含：`安装完成：Sulan NDR <版本>（构建 <build>，git <commit>，架构 <arch>，模式 <mode>，离线 <0|1>）`。
- 日常运维：`ndrctl status`、`ndrctl doctor`、`ndrctl backup`、`ndrctl restore --latest --yes`、`ndrctl upgrade --bundle <离线包>`、`ndrctl uninstall`。

## 4. install.sh 子命令与选项

子命令：

| 子命令 | 说明 |
|---|---|
| `install` | 全新安装；已安装时按幂等重装/升级处理，保留数据/证书/密钥/管理员密码 |
| `upgrade` | 原地升级：自动备份 → 替换代码/前端 → 数据库兼容迁移 → 健康检查；失败自动回滚旧版本 |
| `uninstall` | 停止并移除服务与程序；默认保留数据、证书与备份；`--purge` 彻底删除数据/证书/备份/安装目录与运行用户（不删系统软件包） |
| `status` | 显示安装清单、服务/容器状态、`/version` 与一致性检查 |
| `restart` | 重启服务并做健康检查 |
| `backup` | 创建备份（SQLite 在线热备 + `data/` + `certs/`，默认排除 `data/pcap`）到 `<安装目录>/backups/`；`--include-pcap` 才把 PCAP 一并打包 |
| `restore` | 从备份恢复：`restore <备份.tar.gz>` 或 `restore --latest`；恢复前自动安全备份，失败自动回退；排除 PCAP 的备份只替换归档内数据，保留当前 `data/pcap` |
| `doctor` | 部署体检：系统/架构/虚拟环境/清单/版本一致性/证书/密钥/权限/健康/磁盘/wheelhouse |

常用选项：

| 选项 | 说明 |
|---|---|
| `--mode native\|docker`、`--docker`、`--native` | 部署模式（默认 native） |
| `--offline` | 离线：只使用对应架构的 Linux wheelhouse，不访问网络 |
| `--bundle PATH` | 从离线包（目录、`.zip` 或 `.tar.gz`）安装/升级；隐含 `--offline`，自动校验并安全解压（拒绝绝对路径/`..`） |
| `--source DIR` | 指定发布源目录（默认脚本所在仓库/发布目录） |
| `--data-dir DIR` | 数据目录（默认 `<安装目录>/data`；仅首次 install 设置） |
| `--install-dir DIR` | 安装目录（默认 `/opt/sulan-ndr`） |
| `--port PORT` | HTTPS 端口（默认 9443） |
| `--admin-password PWD` | 指定初始 admin 密码（默认随机；仅字母数字与 `@%+_.-`，8~64 位） |
| `--yes, -y` | 对确认提示自动回答“是” |
| `--purge` | 仅 `uninstall`：彻底删除数据/证书/备份/安装目录/运行用户 |
| `--force` | 允许在非 openEuler 24.03 系统上继续 |
| `--skip-deps` | 跳过 dnf/yum 依赖安装 |
| `--build-frontend` | 缺少 `frontend/dist` 时尝试用本机 Node/npm 构建前端 |
| `--latest` | 仅 `restore`：使用 `backups/` 中最新的备份 |
| `--include-pcap` | 仅 `backup`：把 `data/pcap` 一并打包（默认排除；升级前/恢复前备份始终排除 PCAP） |
| `-h, --help` | 显示帮助 |

### 退出码

| 码 | 含义 |
|---|---|
| 0 | 成功 |
| 1 | 一般失败 |
| 2 | 用法/参数/环境校验失败 |
| 3 | 未安装 |
| 4 | 服务启动或健康检查失败 |
| 5 | 升级/恢复回滚后仍不健康（需人工介入） |

## 5. 安装流程与目录布局

`install` 的主要步骤：环境校验（系统/架构/root/Python）→ 解包或定位发布源 → 复制 backend/frontend/dist/deploy 到版本化发布目录 `releases/<版本>-<时间戳>/` → 创建 `.venv` 并安装依赖（在线 pip；离线 `--no-index --find-links deploy/wheelhouse/<arch>`）→ 生成/复用 TLS 证书 → 写 `ndr.env`（600）→ 执行 `deploy/migrate.py` → 写 systemd 单元（或拉取 compose 容器）→ 启动并做健康/版本校验 → 切换 `current` 指针 → 写 `install.json` 与 `ndrctl`。

> **根分区容量要求**：默认安装的 `/opt/sulan-ndr`（release、`data/` 下的 PCAP/还原文件、`backups/`、`upgrade/`）以及本机 PostgreSQL 数据目录均位于根分区 `/` 上。根分区过小会直接导致采集/升级/数据库写满失败；建议根分区 ≥ 300GB（或把 `/opt` 与 `/var/lib/pgsql` 独立挂载到大容量数据盘），并启用系统设置中的自动保留与磁盘水位清理（默认紧急水位 90% / 目标水位 80%，见 `manuals/安装部署手册.md` §8.3）。升级前备份 `pre_upgrade_*.tar.gz` 同样写入 `/opt/sulan-ndr/backups`。

安装后的目录布局（默认 `/opt/sulan-ndr`）：

```
/opt/sulan-ndr/
  releases/<版本>-<时间戳>/   版本化发布目录（backend/、frontend/dist、.venv、deploy/wheelhouse/...）
  current -> releases/...     当前运行版本（回滚只需切回旧发布目录）
  data/                       持久数据（ndr.db、.secret、pcap/、logs/、...）
  deploy/certs/               TLS 证书 server.crt / server.key
  backups/                    backup_ / pre_upgrade_ / pre_restore_ 备份
  ndr.env                     运行环境（权限 600）
  install.json                安装清单（版本/构建/架构/模式/路径/端口/时间）
```

systemd 单元模板要点：`User=ndr`、`Group=ndr`、Systemd 服务名 `sulan-ndr.service`、`WorkingDirectory=<install>/current`、`EnvironmentFile=<install>/ndr.env`、`ExecStart=<venv>/bin/uvicorn app.main:app --app-dir <install>/current/backend --host 0.0.0.0 --port <port> --ssl-certfile ... --ssl-keyfile ... --proxy-headers --forwarded-allow-ips 127.0.0.1`、`Restart=on-failure`、`TimeoutStopSec=30`、`LimitNOFILE=65535`、`AmbientCapabilities=CAP_NET_RAW`、`NoNewPrivileges=true`、`PrivateTmp=true`、`Environment=PYTHONDONTWRITEBYTECODE=1`（运行期禁写字节码），日志进入 journald；创建 venv 与离线 pip 安装使用 `--no-compile` 并在发布目录清理 `__pycache__/*.pyc`。

## 6. 运行配置（ndr.env）

`install.sh` 写入的键：

| 键 | 说明 |
|---|---|
| `NDR_ENV` | 固定 `production` |
| `NDR_DEMO_MODE`、`NDR_SEED_DEMO` | 默认 `false`；生产不注入演示数据 |
| `NDR_DATA_DIR` | 数据目录 |
| `NDR_TLS_CERT`、`NDR_TLS_KEY`、`NDR_CERTS_DIR` | 证书/私钥路径与证书目录 |
| `NDR_HTTPS_PORT` | HTTPS 端口 |
| `NDR_HTTP_HOST` | 默认 `127.0.0.1` |
| `NDR_LOG_LEVEL` | 默认 `INFO` |
| `NDR_BUILD`、`NDR_GIT_COMMIT`、`NDR_ARCH`、`NDR_OFFLINE` | 构建元信息（`/api/v1/version` 与安装/发布时注入 `frontend/dist/index.html` 的 `<meta name="ndr-version">` / `<meta name="ndr-build">` 一致性来源） |
| `NDR_IMAGE`、`NDR_IMAGE_TAG`、`NDR_BUILD_CONTEXT` | Docker 镜像名/标签/构建上下文 |
| `NDR_INITIAL_ADMIN_PASSWORD` | 初始 admin 密码（可选；未设置时后端首次启动随机生成并写入 `<data_dir>/initial_admin_password.txt`，0600，首登改密后删除；首登强制改密）。管理员完成改密后此键即失效：请手动从 `ndr.env` 删除；`ndrctl doctor` 会在 `must_change_password=0` 且该键仍存在时给出 **E-04** WARN。**T59 起升级保留语义**：`install.sh upgrade` 不会重新生成/回写用户已删除的该键，已有值原样保留不覆盖；仅首次全新安装（或现有 env 缺少必要键且尚无管理员）按安全规则生成/写入（T44 主机升级曾回写，已由 T59 修复；断言见 `verify_deploy.sh` 第 15 节）。 |

其他可调环境变量：`NDR_DOCKER_NETWORK=host`（Docker 切换 host compose）、`NDR_SYSLOG_PORT`（compose Syslog 端口映射，默认 5514）、`NDR_CAPTURE_INTERFACE`（采集网卡）、`NDR_RESPONSE_LIVE_ENABLED`（默认 `false`，防火墙联动 live 需显式开启并受审批/审计约束）、`NDR_HOST_OPS_ENABLED`（默认 `false`，主机运维操作开关）。修改 `ndr.env` 后执行 `ndrctl restart` 生效。

**可选性能与缓存参数（t6 起；全部有默认值，默认即旧行为，单机离线部署无需新增任何依赖或服务）**：

| 键 | 默认 | 说明 |
|---|---|---|
| `NDR_CAPTURE_MAX_DISK_PERCENT` | `94` | 实时采集写 PCAP 的磁盘使用率上限（%）；达到后暂停写新 PCAP（流/告警仍入库），避免写满根分区。 |
| `NDR_CAPTURE_MIN_FREE_MB` | `1024` | 实时采集写 PCAP 的最小可用空间（MB）；低于该值同样暂停写 PCAP。 |
| `NDR_DASHBOARD_CACHE_TTL` | `30` | 非 realtime 仪表盘快照的进程内 TTL（秒），`0` 关闭缓存。 |
| `NDR_ALERT_STATS_CACHE_TTL` | `15` | `GET /alerts/stats` 默认近 24h 统计的进程内短缓存（秒），告警变更即失效，`0` 关闭。 |
| `NDR_DASHBOARD_INFLIGHT_WAIT` | `120` | 同一快照并发重建时等待 leader 的上限（秒，夹取 1–600，非法值回默认）。应不小于该部署最慢的长窗构建耗时；旧版本固定 30s。 |
| `NDR_CACHE_BACKEND` | `memory` | `memory`（默认，进程内字典）或 `redis`（启用可选共享 L2）。默认路径不导入 `redis` 包。 |
| `NDR_REDIS_URL` | `redis://127.0.0.1:6379/0` | 仅 `NDR_CACHE_BACKEND=redis` 时使用；可含口令，**不要**写入日志/工单/截图。诊断用 `cache_store.stats()` 对 userinfo 与错误文本做脱敏（`***@`）。 |
| `NDR_REDIS_KEY_PREFIX` | `ndr:dash:` | 键命名空间；清理只删除本前缀下（可选子前缀）的键，不会碰共享 Redis 里的其它键。 |
| `NDR_REDIS_TIMEOUT` | `0.2` | 连接/读写超时（秒，夹取 0.01–5.0）。 |
| `NDR_REDIS_RETRY_SECONDS` | `30` | 失败熔断秒数（0–3600）：Redis 任一错误后在此期间不再尝试，回退本地 L1/重建；到期自动重连。 |
| `NDR_REDIS_MAX_VALUE_BYTES` | `2000000` | 单个快照 JSON 的 UTF-8 字节上限（最小 1024），超限跳过写 L2。 |
| `NDR_DASHBOARD_SNAPSHOT` | `1` | t17 大库长窗口快照总开关（`0/false/off/no` 关闭，回退同步构建，旧行为）。 |
| `NDR_DASHBOARD_SNAPSHOT_TTL` | `300` | 快照“新鲜”秒数；过期后仍先返回旧快照（`snapshot_stale:true`）并在后台单飞重建。 |
| `NDR_DASHBOARD_SNAPSHOT_WAIT` | `8` | 首次无快照时请求等待构建的上限（秒，夹取 0–60）；超时返回 `computing:true` 的降级占位，后台继续构建。 |
| `NDR_DASHBOARD_SNAPSHOT_MIN_WINDOW` | `86400` | 启用快照的最小命名窗口秒数（默认仅 24h/7d 等 ≥24h 窗口；1h/6h/realtime 与自定义起止时间走同步路径）。 |
| `NDR_DASHBOARD_SNAPSHOT_MIN_FLOWS` | `100000` | 表规模门槛，以 `max(flows.id)` 近似；小库走同步构建，保持读己之写。 |
| `NDR_DASHBOARD_SNAPSHOT_ERROR_COOLDOWN` | `30` | 后台构建失败后的冷却秒数，期间不再为该键启动重建，避免失败热循环。 |
| `NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH` | `30` | t21 成功重建后的最小刷新间隔（秒，≥0；非法值回默认）。即使快照 TTL 比构建耗时更短，也不会连续重启同一个键；全局重建闸门同时只跑一个重聚合（其它键排队、保持 computing）。 |
| `NDR_CAPTURE_WRITE_QUEUE_CHUNKS` | `512` | t18 实时采集写队列容量（块，夹取 1–8192）。收包线程只在内存排队；队列满时丢弃最旧未写块并记 warning（会丢包计数），不阻塞收包。 |
| `NDR_CAPTURE_WRITE_DRAIN_SECONDS` | `30` | t18 实时任务结束/失败时等待后台写入线程排空的上限秒数（夹取 0–600）。超时不会放弃写入：后台 daemon 线程继续提交，直到完成或进程退出。 |
| `NDR_WS_TICKET_MAX_ENTRIES` | `10000` | t19 WebSocket 一次性票据的进程内条目上限（夹取 1–200000，非法值回默认）。满时先清过期项，再淘汰最久未消费的票据；仅记 warning 与计数。不要在运行中随意改小，否则会提前淘汰尚未过期的票据。 |
| `NDR_API_TOKEN_USAGE_INTERVAL` | `60` | t21 同一 API 令牌两次使用元数据落库的最小间隔（秒，夹取 1–3600，NaN/非法值回默认）。只节流 `last_used_at`/`last_used_ip` 的异步更新，不改变鉴权校验或响应；不会立即清理旧值。 |

Redis L2 的启用是**可选增强**：除设置 `NDR_CACHE_BACKEND=redis` 外，还需部署机已有 Redis 服务，并在离线 wheelhouse 中补入 `redis` Python 包（默认依赖清单未新增）。未安装包、服务不可达、命令报错或返回值损坏时均 fail-open：接口不会因此失败，只是退回与默认部署相同的本地缓存路径。启用与降级验证步骤、TSDB/Kafka 的评估结论见 [STORAGE_ARCHITECTURE.md](STORAGE_ARCHITECTURE.md)。

t18 的采集锁隔离参数 `NDR_CAPTURE_*` 仅调整进程内采集写队列的容量与收尾等待，不引入新服务、表或依赖。队列是有界内存缓冲而非持久化 MQ：数据库长时间不可用或队列过小时会丢弃最旧块，需结合日志与采集计数判断；排障见 [OPERATIONS.md](OPERATIONS.md) §8.4，机制与压测边界见 [PERFORMANCE.md](PERFORMANCE.md) §10。

t19 起 WebSocket 一次性票据保存在**单进程内存**（不是数据库或 Redis），签发不再等待 SQLite 写锁；默认只支持一个 uvicorn worker，多 worker 不共享票据，重启会使未过期票据失效（客户端重取即可）。票据审计在锁争用时最多等待约 50ms 后跳过，不阻断签发；正常无锁时仍写审计。部署默认保持不变，排障与 `/health` 的 `ticket_store` 计数见 [OPERATIONS.md](OPERATIONS.md) §8.5，机制与边界见 [PERFORMANCE.md](PERFORMANCE.md) §11。

t21 的优化不增加配置依赖：API 令牌鉴权不再在请求路径提交用量，改由一个合并更新的后台 daemon 线程按 `NDR_API_TOKEN_USAGE_INTERVAL` 节流；进程退出时尚未落库的用量可能丢失（下次使用后重新调度，不阻断鉴权）。实时采集任务响应/健康中的 `packets_captured`、`bytes_captured` 可暂时高于已提交值，包含已分析但尚未提交（或正在等锁）的块，丢弃的块不计入，数据库持久值仍是已提交计数；t24 起分析与 TLS 密钥短读前移到写锁等待之前，等锁期间 overlay 仍可前进。`NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH` 与重建闸门只影响大库长窗口快照的后台刷新频率与串行度，关闭快照（`NDR_DASHBOARD_SNAPSHOT=0`）仍可回退同步路径。依据与边界见 [PERFORMANCE.md](PERFORMANCE.md) §13、[OPERATIONS.md](OPERATIONS.md) §8.6。

## 7. 升级与回滚

```bash
# 在线/源码升级
sudo bash install.sh upgrade --yes
# 离线升级（推荐：使用新版本离线 ZIP）
sudo bash install.sh upgrade --bundle sulan-ndr-1.0.1-offline-all.zip --yes
# 已安装后也可用 ndrctl
ndrctl upgrade --bundle sulan-ndr-1.0.1-offline-all.zip
```

流程：**旧服务保持在线**时并行执行 `backup_create`（生成 `backups/pre_upgrade_<旧版本>_*.tar.gz`，pre-upgrade 自动尝试 `--compresslevel 1` 快速压缩）与解出/复制新版本到新发布目录并建 venv；两者均成功后短暂停止旧服务 → `deploy/migrate.py` 做兼容迁移（自动补建缺失表、为已有表补缺失列，事务内完成）→ 切换 `current` → 启动并校验 `/api/v1/health` 与 `/api/v1/version`。任一准备步骤失败会清理新发布目录并退出，旧服务不停止；若迁移、启动或健康/版本校验任一失败：自动切回旧发布目录并重启旧版本，打印备份位置与恢复提示；回滚后仍不健康返回退出码 5。升级成功后输出 `升级完成：OLD → NEW`。

升级前备份 `pre_upgrade_*` 默认排除 `data/pcap`（manifest `excluded_pcap=true`），因此不再把大体积抓包证据重复打包；升级失败回滚只恢复 `data/ndr.db` 并保留现有 PCAP，语义不变。升级前备份失败会中止升级并清理新发布目录，此时旧服务尚未停止、继续以旧版本运行（不再需要重启旧服务）。升级成功后按保留策略清理备份（见 §8）。

**旧品牌安装自动迁移（T44 已移除）**：`install.sh` 与 `deploy/lib/common.sh` 已删除 `NDR_LEGACY_*` 兼容常量与 `migrate_legacy_install_if_needed` 逻辑，当前只支持新的 `/opt/sulan-ndr` 安装目录与 `sulan-ndr.service`。已完成迁移的既有主机（例如本实验主机，T41 历史从旧品牌安装迁移到溯澜 NDR）可直接执行 `upgrade` 正常升级；仍处于旧品牌安装目录/旧 systemd 单元的安装不在自动迁移范围内，请先备份 `data/`、证书与 `ndr.env`，再按新品牌全新安装并人工迁移数据（不提供自动迁移；Docker 旧容器/旧 compose 项目迁移亦不再提供）。T41 历史迁移的实机记录保留在 `docs/DEPLOYMENT_VERIFICATION.md`。

### 7.1 系统内离线升级（T75，部署侧能力）

> 不要求人工 SSH：管理端上传发布 ZIP，由 root 助手校验并调用 `install.sh upgrade`。上传/状态/审计 API 由 T74 提供；本节为部署侧契约（助手、作业目录、systemd 单元与安装器行为）。

- 组件：`deploy/offline_upgrade_helper.py`（仅 Python 3.11 标准库，安装到 `<install_home>/deploy/offline_upgrade_helper.py`，root:root 755）；单元模板 `deploy/systemd/sulan-ndr-offline-upgrade.path.in` 与 `sulan-ndr-offline-upgrade.service.in`（`PathChanged=@INSTALL_DIR@/upgrade/queue` 触发 oneshot root 助手，`Environment=PYTHONDONTWRITEBYTECODE=1`、`UMask=0027`、`TimeoutStartSec=3600`、`NoNewPrivileges=false`）。
- 目录：`<install_home>/upgrade/{jobs,queue,files,status,logs}`（安装时创建，750，属主 `ndr:ndr`）；`ndr.env` 写入 `NDR_INSTALL_HOME=<install_home>`。助手只从自身路径（必须位于 `<home>/deploy/`）推导 `<home>` 与 `install.sh`，不读取环境变量决定安装目录。
- 作业：`upgrade/jobs/<job_id>.json`（`job_id` 形如 `upg-YYYYMMDD-HHMMSS-<12位hex>`，字段 `schema=1/job_id/filename/zip_sha256/sha256_source/zip_path` 及可选 `target_version/target_build/target_edition/current_version/current_build`，`zip_path` 必须为 `<home>/upgrade/files/<job_id>/<filename>`）；在 `upgrade/queue/` 写入 `<job_id>.trigger` 即触发。助手加锁后串行处理全部 trigger，结束后删除 trigger 与暂存 ZIP；非 root 拒绝执行。
- 校验：流式 SHA-256 与作业一致；ZIP 上限 512 MiB、解压上限 1 GiB、20,000 条目；拒绝绝对路径、`..`、多顶层、符号链接/特殊文件、重复/加密/压缩异常；要求顶层含 `RELEASE.json`、`VERSION`、`LICENSE`、`install.sh`、`backend/app/main.py`、`frontend/dist/index.html`；`RELEASE.json` 的 `product="Sulan NDR"`、`package_format="1"`、`license="MPL-2.0"`、`arch` 为 `all` 或本机架构、`VERSION` 一致、声明目标匹配；本机架构 wheelhouse 与 wheel 文件名（Python 3.11/本机架构）校验通过。
- 执行：`<home>/install.sh upgrade --bundle <staged_zip> --yes`（参数数组、不经 shell、清理敏感环境变量）。成功后核对 `install.json` 的 version/build 与目标一致为 `succeeded`；失败且检测到回滚信号并回到旧版本（非退出码 5）为 `rolled_back`，否则 `failed`（退出码 5 提示回滚未成功）。
- 状态/日志：`upgrade/status/<job_id>.json` 原子写 0640（`status`=`validating|upgrading|restarting|succeeded|rolled_back|failed`、`progress/stage/message/error`、`from_*/to_*`、`backup_name`、`exit_code`、`log_tail`）；日志 `upgrade/logs/<job_id>.log`；`message/error/log_tail` 脱敏（Bearer、URL userinfo、password/token/secret/api_key/authorization/ws_ticket/confirm_token 等），`log_tail` 上限 50 行/8 KiB。
- 兼容与卸载：旧发布包无助手时 `install.sh` 告警 `旧发布包兼容：跳过系统内离线升级能力安装` 并继续成功安装，不写单元；`uninstall` 停用/删除两个 offline 单元并清理队列 trigger。
- 验证：`deploy/tests/verify_offline_upgrade.py --helper <path>`（当前 109 条，Windows 夹具）；`verify_deploy.sh` 第 18 节（安装产物/单元/权限/仅标准库/自测/卸载/旧包兼容，mock+sysroot）。未验边界：真实 systemd `.path` 触发与真实 root 助手实机端到端升级（实机仍用 SSH/本地 `install.sh upgrade`）；Windows symlink ZIP 拒绝用例受平台权限限制。

## 8. 备份与恢复

- 创建：`ndrctl backup`（或 `bash install.sh backup`），归档写入 `<安装目录>/backups/backup_<版本>_<UTC时间>.tar.gz`，内容为 `data/`（SQLite 在线热备）、`certs/`、`manifest.json`，输出 `备份完成: <路径>`。`backup.py create --compresslevel 1..9` 可指定 gzip 压缩级别（默认 6；级别 1 更快、体积略大，pre-upgrade 自动优先使用 1），级别写入 manifest 与 JSON 输出 `compresslevel`。
- **默认排除 PCAP**：`backup.py create` 默认跳过 `data/pcap`（体积最大的抓包证据），manifest 写入 `excluded_pcap=true`、`pcap_included=false`、`excluded=["data/pcap"]`、`pcap_present`（当时是否存在 PCAP 目录）；`backup.py inspect` 输出 `excluded_pcap` / `pcap_included` / `has_pcap` / `restore_mode`（`merge` 或 `replace`）。需要完整取证备份时用 `ndrctl backup --include-pcap`（或 `backup.py create --include-pcap`），manifest 记 `excluded_pcap=false`、`pcap_included=true`、`excluded=[]`。旧包没有这些字段，`inspect` 按 `excluded_pcap=false`（全量包）对待。升级前备份 `pre_upgrade_*` 与恢复前安全备份 `pre_restore_*` 一律默认排除 PCAP。
- 恢复：`ndrctl restore <归档> --yes` 或 `ndrctl restore --latest --yes`。步骤：用 `deploy/backup.py inspect` 校验归档 → 检查不安全路径（绝对路径/`..`）→ 停止服务 → 生成 `pre_restore_*.tar.gz` 安全备份 → 解包 → 按 manifest 选择恢复方式 → 启动并做健康/版本校验。
- **旧全量包（含 PCAP）**：manifest 无 `excluded_pcap` 或为 false → 整目录替换 `data/`、`certs/`（与旧行为一致，PCAP 一并恢复）。
- **排除 PCAP 的新包（`excluded_pcap=true`）**：合并恢复——只替换归档里实际存在的 `data/` 顶层项；归档未包含的现有项（如 `data/pcap`）原样保留并移入新数据目录；归档带 `data/ndr.db` 时旧 `ndr.db-wal/-shm/-journal` 不并入新库（随旧目录回滚）。
- 失败回退：恢复后健康/版本检查失败时自动回退到恢复前的数据与证书并重启，输出 `已回退到恢复前状态`，退出码 1；若回退后仍不健康退出码 5。合并恢复的回退会先把从旧目录移出的未入包项（如 `data/pcap`）移回，再整体还原旧 `data/`、`certs/`，保证回滚不丢 PCAP。
- 备份保留（`backup.py prune`，由 `prune_backups` 在 `backup` 成功后、升级成功后、恢复成功后调用）：
  - 只管理本工具命名的 `backup_*.tar.gz`（手动）、`pre_upgrade_*.tar.gz`（升级前）、`pre_restore_*.tar.gz`（恢复安全备份）；其它文件一律不碰。
  - 默认每类保留最近 5 / 3 / 2 份（手动 / 升级前 / 恢复安全备份）；最大年龄 30 天；总量上限 5120 MiB。按 mtime 新→旧计数，超量从最旧的非保护项开始删，超总量同样从最旧的非保护项开始删。
  - **永远保护**：最新一份受管备份（全局最新可恢复点）、最新一份 `pre_restore_*` 恢复安全备份、以及 `--protect` 指定的文件（调用点会保护刚创建的备份 / 刚恢复用的归档）。受保护项不占数量配额；若只剩受保护项仍超总量，则保留并在结果里 `within_limit=false`。
  - 查看/预演：`python3 deploy/backup.py prune --dir <安装目录>/backups --dry-run`（输出 JSON：`deleted`/`kept`/`skipped`/`total_bytes`/`freed_bytes`/`within_limit`）。可调参数 `--keep-upgrade` / `--keep-manual` / `--keep-restore` / `--max-age-days` / `--max-total-mb`（0 表示关闭该维度；负数量表示不按数量限制）；`--protect FILE` 可重复。
  - 清理失败只告警、不影响备份/升级/恢复主流程；空目录或目录不存在直接返回 `ok=true`。`restore --latest` 语义不变（仍是 backups/ 中 mtime 最新的 `*.tar.gz`，含 `pre_restore_*`）。

## 9. 卸载

```bash
ndrctl uninstall            # 停止并移除服务与程序；保留 data/、certs/、backups/ 与安装清单
ndrctl uninstall --purge --yes   # 彻底删除数据、证书、备份、安装目录与运行用户（不删系统软件包）
```

默认卸载后控制台不可访问，数据与证书保留，可使用同一 `--data-dir` 重新 `install` 复用；`--purge` 需交互确认（非交互需 `--yes`），否则中止。卸载只清理本产品创建的资源，不执行 `dnf remove` 等系统包卸载。

## 10. Docker 模式

- `deploy/docker-compose.yml`（bridge，默认）：服务 `ndr-center`，映射 `NDR_HTTPS_PORT:9443` 与 `NDR_SYSLOG_PORT:5514`（udp+tcp），挂载 `NDR_DATA_DIR:/app/data`、`NDR_CERTS_DIR:/app/certs`，`healthcheck` 调用 `deploy/healthcheck.py --port 9443 --insecure`，日志 `json-file` 20m×5。
- `deploy/docker-compose.host.yml`（host 网络，设置 `NDR_DOCKER_NETWORK=host` 时使用）：`network_mode: host`，`cap_add: NET_RAW, NET_ADMIN`，直接监听主机端口，适合旁路实时采集场景。
- 镜像构建：`deploy/Dockerfile` 基于 Python 3.11，按 `TARGETARCH` 选择对应 wheelhouse；支持在线 pip 与离线 `--no-index`。`scripts/build-release.sh --docker` 额外导出 `deploy/images/sulan-ndr-<ver>-<arch>-image.tar` 用于离线 `docker load`。
- `ndrctl` 通过 `docker compose -p sulan-ndr --env-file <install>/ndr.env` 管理容器。
- 离线 Docker：使用 `--docker` 构建的镜像 tar 导入后安装，`--offline` 与 compose 配合不拉取外部镜像。

## 11. 离线包与 wheelhouse 构建

```bash
# 构建 x86_64 中心包 + offline-all 合并包 + x86_64 探针包到仓库根 releases/（默认），生成 SHA256SUMS
bash scripts/build-release.sh --arch all
# 仅构建 x86_64 中心包与探针包（不生成 offline-all）
bash scripts/build-release.sh --arch x86_64
# 附带导出 Docker 镜像 tar（仅 x86_64）
bash scripts/build-release.sh --arch all --docker
# 可在构建机/仓库检查 ZIP 明细与敏感扫描记录
python3 scripts/release_zip.py list releases/sulan-ndr-1.0.0-offline-all.zip
# 重新下载并校验 x86_64 wheelhouse（需要 Python 3.11 与 pip）
bash scripts/build-wheelhouse.sh --arch x86_64
python3 deploy/wheelhouse/verify_wheelhouse.py --requirements backend/requirements.txt   # 校验 MANIFEST/SHA256SUMS
```

`releases/` 历史产物记录（**T72 时期，1.0.0 五包/双架构**；v2.0.1 起仅 x86_64 三包，当前资产见根 `RELEASE_NOTES.md` 与 `releases/SHA256SUMS`）：按 T72 时期源码重建的**五份 ZIP**（中心 x86_64/aarch64/offline-all + 独立探针 x86_64/aarch64）与 `SHA256SUMS`，构建号 **`1.0.0.20261216033959.nogit`**，大小与 SHA-256 见下表与仓库根 `releases/SHA256SUMS`（`sha256sum -c` 全部 OK）。最终源树门禁：后端全量 **1023 passed / 31 deselected（重复 wrapper 收集去重，非 skip）**、0 failed/error/skipped；前端 `tsc` 0 / Vitest **63 文件 497 用例** / build 成功；`smoke_backend.py` **88/88**；`verify_deploy.sh` 19 段 **PASS=680 / FAIL=0**；`verify_probe_install.sh` **PASS=150 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（各 36 wheel）；发布扫描 10 标签 0 违规；新主机 `203.0.113.10` 实机验收通过。

| 文件 | 大小（字节） | SHA-256 |
|---|---:|---|
| `sulan-ndr-1.0.0-linux-x86_64.zip` | 23,167,371 | `35324063f734ef5af1d642eadbc2bd3309a64dbb288cd64578872ebe064fc002` |
| `sulan-ndr-1.0.0-linux-aarch64.zip` | 22,971,972 | `c09f210df68d78caeeef00078097a4fa798dcd15b5ddd12d2415bf2a1efa04ff` |
| `sulan-ndr-1.0.0-offline-all.zip` | 82,106,884 | `d71c0713f11602673642947c96fe3eebceee659858726f1e1ec7e82df6ea6f08` |
| `sulan-probe-1.0.0-linux-x86_64.zip` | 21,494,808 | `0d4cd2904d0c2ddc273b56370bdac55f121be10fcf565d4daadc6e0ec03db104` |
| `sulan-probe-1.0.0-linux-aarch64.zip` | 21,299,410 | `78049767a162a991af1929f82b95b3291bd7c80e46151521cf310019b0329fcb` |
| `SHA256SUMS` | 五个包的 SHA-256；安装前执行 `sha256sum -c SHA256SUMS` |

上述构建号与五包字节数/SHA-256 为 T72 终建实测（`1.0.0.20261216033959.nogit`）；五份 ZIP 顶层均含 `LICENSE`（MPL-2.0 原文 16,726 字节、373 行、SHA-256 `fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85`，`RELEASE.json` 含 `license=MPL-2.0` 与 `edition=release`（中心包不含演示种子、演示 PCAP、seed_demo.py、smoke_backend.py；探针包不携带演示回退））；每个 ZIP 另含 `deploy/offline_upgrade_helper.py`（T75 系统内离线升级 root 助手）、`deploy/systemd/sulan-ndr-offline-upgrade.path.in`/`service.in`、`deploy/lib/pip_progress.py`（T66 在线安装依赖进度显示，权限 755）与 `deploy` 其余脚本；以仓库根 `releases/SHA256SUMS`、各包内 `RELEASE.json` 及验证记录 [`docs/DEPLOYMENT_VERIFICATION.md`](DEPLOYMENT_VERIFICATION.md) 为准（发布包内文档为终建前快照时以 `RELEASE.json`/外层 `SHA256SUMS` 为准；另见 `README.md` §11）。
包内目录 `sulan-ndr-<ver>/` 含 `install.sh`、`VERSION`、`LICENSE`、`RELEASE.json`（version/build/build_time/git_commit/license/edition）、`README.md`、`manuals/`、`backend/`、`frontend/dist/`、`deploy/`（wheelhouse、Dockerfile、compose、migrate.py、backup.py、offline_upgrade_helper.py、systemd 单元模板、lib/pip_progress.py、healthcheck.py）、`scripts/`、`docs/`；安装器会把 `LICENSE` 复制到安装后的 `current/LICENSE`。使用前请 `sha256sum -c SHA256SUMS` 并核对 `RELEASE.json` 与前端 `index.html` 注入的 `ndr-version`/`ndr-build` meta、`/api/v1/version` 的构建号一致（安装脚本 `install.sh` 与 `scripts/build-release.sh` 会写入/校验这些标记）。

## 12. 分布式探针部署

探针以独立发布 ZIP 交付，不再要求把中心仓库复制到边缘主机。`scripts/build-release.sh --arch all` 会在仓库根 `releases/` 生成 x86_64 探针包 `sulan-probe-<ver>-linux-x86_64.zip`，并放入 `offline-all` 的 `probe/` 子目录；总 `SHA256SUMS` 覆盖这些产物。探针包内包含 `install-probe.sh`、所需 `backend/app` 与 `backend/probe` 代码、离线 `wheelhouse/x86_64`、systemd 单元模板、`probe.env.example`、`RELEASE.json` 与 `README.md`。v2.0.1 起不提供 aarch64 探针包。

### 12.1 一键安装流程

1. **中心创建注册令牌**：控制台「分布式探针」或管理员 API：

   ```bash
   curl -k -X POST https://<center>:9443/api/v1/distributed/enrollment-tokens \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"description":"edge-01","group_name":"edge","max_uses":1,"expires_in_hours":24}'
   ```

   响应中的一次性明文 `token` 只显示一次，保存到探针主机权限 600 的文件（如 `/root/enroll.token`）；分组由令牌的 `group_name` 决定。
2. **下载/校验/解包探针包**：在 x86_64 探针主机取得 `sulan-probe-<ver>-linux-x86_64.zip`（`releases/` 或 `offline-all` 的 `probe/` 子目录），`sha256sum -c SHA256SUMS` 核对后 `python3 -m zipfile -e sulan-probe-<ver>-linux-x86_64.zip . && cd sulan-probe-<ver>`（有 `unzip` 也可解压）；也可不解压，直接用 `install-probe.sh --bundle <zip>`。
3. **执行安装**（root）：

   ```bash
   sudo ./install-probe.sh --center https://<center>:9443 \
     --token-file /root/enroll.token --name probe-edge-01 --interface eth0 \
     [--ca-cert /root/center-ca.pem | --insecure]
   # 或使用 ZIP 安装（内置校验与安全解压）
   sudo ./install-probe.sh --bundle sulan-probe-<ver>-linux-<arch>.zip \
     --center https://<center>:9443 --token-file /root/enroll.token \
     --name probe-edge-01 --interface eth0 [--ca-cert /root/center-ca.pem | --insecure]
   ```

   安装器校验参数/架构/Python 3.11/包完整性后，离线 venv 安装（包内 wheelhouse，`--no-index --find-links`、`--no-compile`）、`probe_entry.py enroll` 注册（令牌仅经 600 临时文件或环境变量传递，不出现在 argv/日志/`probe.env`）、事务式切换程序目录、写 `/opt/sulan-probe/probe.env`（600，无令牌）与 `/etc/systemd/system/sulan-probe.service`（专用用户 `sulan-probe`、`CAP_NET_RAW`、`PYTHONDONTWRITEBYTECODE=1`；`ExecStart=/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`，`StartLimit*` 位于 `[Unit]`；`run_probe.sh` 将 `NDR_DATA_DIR` 默认指向探针数据目录），启用并启动后做本地 `status` 自检；任一步失败自动回滚（恢复旧程序/env/unit/数据快照，清理本次新建的用户/目录/单元）。

   常用选项：`--group`（仅首次注册提示/本地回退，不改变令牌分组）、`--hostname`、`--prefix`（默认 `/opt/sulan-probe`）、`--data-dir`（默认 `/var/lib/sulan-probe`）、`--user`、`--no-start`、`--dry-run`、`--sysroot`（测试用）；子命令 `status`、`uninstall [--purge]`。中心自签证书推荐 `--ca-cert`（仍校验证书 SAN，须覆盖探针实际访问地址）；`--insecure` 仅受控环境显式使用并告警。
4. **验证**：`sudo /opt/sulan-probe/install-probe.sh status`、`systemctl status sulan-probe`、`journalctl -u sulan-probe -n 100`；中心节点列表在线/心跳/积压归零。中心只读接口 `GET /api/v1/distributed/probe-deploy-info`（viewer+）返回包名、安装命令模板、要求与文档路径供控制台展示，不含凭据。
5. **升级**：用同架构新探针 ZIP 再次执行 `install-probe.sh --center https://<center>:9443 ...`（可配合 `--bundle /root/sulan-probe-1.0.1-linux-x86_64.zip` 直接升级），或解包后执行；检测到 `<data-dir>/node.json` 且中心 URL 一致时复用节点身份，无需再次提供令牌；事务失败自动回滚旧版本。
6. **卸载**：`sudo /opt/sulan-probe/install-probe.sh uninstall`（默认保留数据目录 `/var/lib/sulan-probe`）；`uninstall --purge` 同时删除数据目录（含 `node.json`、队列与未上传数据）。

### 12.2 运行与采集模式

- 探针只需**出站**访问中心 9443/tcp；不监听入站端口，中心无需主动访问探针。探针每 30s 心跳（中心 90s 无心跳标 `offline`），本地 SQLite 队列（WAL，默认 512MB）断网续传，按 `batch_id`+校验和幂等上传到 `/api/v1/probe/ingest/{data_type}`。
- 发布包默认 `PROBE_CAPTURE_MODE=live`：`probe_entry.py` 包装探针采集逻辑，使用 capture 引擎 `live_capture`（Linux AF_PACKET，需要 root 或服务授予的 `CAP_NET_RAW`）在 `--interface` 指定网卡旁路抓包。未指定网卡、无 raw 权限、平台不支持或抓包异常时告警一次并回退内置演示/回放，不中断探针；**回退不代表真实抓包成功**，需检查日志并修正网卡/权限。
- 回放/演示通过 `probe.env` 配置 `PROBE_PCAP=<file>`（固定回放，优先于实时）、`PROBE_CAPTURE_MODE=demo`/`off`（跳过实时包装），改后 `systemctl restart sulan-probe`；安装器不提供 `--pcap`/`--no-demo` 选项，手动前台排障可先停服务再用 `PROBE_ENV_FILE=/opt/sulan-probe/probe.env /opt/sulan-probe/app/deploy/probe/run_probe.sh run --pcap ... --no-demo` 透传给 CLI。
- 节点分组以令牌 `group_name` 为准；探针 CLI `--group-name`/安装器 `--group` 仅本地回退提示。`upgrade` 中心命令只回执版本，不替换程序；升级由新探针包的 `install-probe.sh` 完成。
- 详细步骤、排障、验证边界见 `deploy/probe/README.md`；本地安装器测试 `deploy/tests/verify_probe_install.sh`（mock HTTPS 中心 + mock systemctl/useradd/chmod/sysroot，**145 项断言通过**，含 ZIP 安全解压、独立 `install-probe.sh --bundle ZIP --dry-run` 与安装/升级后 `app/LICENSE` 校验）；**T55 已在本机 openEuler 24.03 x86_64 真实 systemd 完成单探针安装/注册/心跳/ens192 live 采集上报/卸载验收**（期间修复安装器用户创建先于 chown、unit `ExecStart` 用 `/bin/sh` 执行 `run_probe.sh`、`StartLimit*` 节位置及 `NDR_DATA_DIR` 等真机问题）；**T64 起探针发布物改为 ZIP，ZIP 安装器由 `verify_probe_install.sh` mock/sysroot 145 断言覆盖（含 `app/LICENSE`）；T64 真实主机验收为中心 ZIP 升级，未重新在主机安装 ZIP 版探针（真实探针安装证据为 T55 tar.gz 版）；真实 aarch64、多探针并发与断网续传仍未实机验证。**

## 13. 安全说明

- 初始管理员密码随机生成，仅写入 `ndr.env`（600），安装输出不含明文；未通过环境变量指定时后端写入 `data/initial_admin_password.txt`（0600）；首次登录强制改密，改密后自动删除 `data/initial_admin_password.txt`。注意：`ndr.env` 中的 `NDR_INITIAL_ADMIN_PASSWORD` 值**不会**被产品自动清除；改密后该值已失效，请手动从 `ndr.env` 删除该行。**T59 起升级保留**：`install.sh upgrade` 不会重新生成/回写已删除的该键，也不会重置已有管理员口令；仅首次全新安装（或现有 env 缺少必要键且尚无管理员）按安全规则生成/写入。`ndrctl doctor` 在 `must_change_password=0` 且该键仍存在时给出 **E-04** WARN（不阻断退出码）；T44 主机已清理并达到 doctor PASS=22 / WARN=0 / FAIL=0。
- 可选能力：默认发布包不包含 `cryptography` 与 `paramiko`。缺失时 `/api/v1/system/info` 的 `capabilities.tls_cert_parse` / `capabilities.ssh_cli` 标记 `available=false`（`reason="missing"`），TLS 证书解析降级为元数据（仅 sha256/der_length），防火墙 SSH CLI 适配器不可用；其余功能不受影响，安装对应 wheel 后自动启用。
- TLS：安装时生成自签证书（`deploy/certs/server.crt`/`server.key`，私钥 600）；生产建议替换为 CA 签发证书后 `ndrctl restart`。
- 服务进程以 `ndr` 系统用户运行（`sulan-ndr.service`），`NoNewPrivileges=true`、`PrivateTmp=true`；仅授予 `CAP_NET_RAW` 以支持旁路采集。
- 防火墙响应处置默认 `simulated`（不真正下发），live 模式需环境变量/设置/审批/审计多重门禁；主机运维操作默认关闭（`NDR_HOST_OPS_ENABLED=false`）。
- Docker host 网络模式授予 `NET_RAW`/`NET_ADMIN` 会扩大容器网络权限，仅在需要旁路实时采集时启用。
- 证书、`ndr.env`、备份包包含敏感信息，应限制目录权限并纳入备份介质保护。
- 卸载默认保留数据与证书，`--purge` 删除前必须确认。

## 14. 验证记录

### 14.1 隔离模拟验证（Windows 开发机 + Git bash）

`deploy/tests/verify_deploy.sh` 通过 mockbin（模拟 `systemctl`、`dnf`/`yum`、`openssl`、`useradd`、`chown`、`curl`、`python3 venv/pip`、`ln` 等）与 mock 健康服务，在临时 sysroot 中完整执行 19 个验证段落（1–18 节 + 2b 生产模式安全节；T72 新增发布包 release edition/去演示载荷断言与 18.1 UMask/18.5 umask 077 权限回归），候选包为 ZIP 时先做 `sha256sum` 校验与 `python3 -m zipfile` 解压：

1. `--help` 与参数校验
2. 离线包安装（`--offline --bundle`，原生 systemd 模式，含 x86_64 架构校验（强制 aarch64 被拒绝）与 wheelhouse `--find-links` 断言、最终包载荷文件与 nginx HTTPS/HSTS/CSP/安全头静态断言；安装目录零 `__pycache__/*.pyc`、零旧品牌残留、初始管理员 `must_change_password=1` 与 doctor 不误报 E-04）
2b. 生产模式安全行为（独立临时数据目录、空前端目录：F-01 随机初始口令文件生成/旧固定口令 401/首登强制改密/改密后文件删除；`/docs`、`/redoc`、`/api/v1/openapi.json` 关闭；`/api/v1/health` 可用）
3. `status` / `doctor` / `backup`
4. 幂等重装（命中已安装走 upgrade 流程，保留数据/密钥/证书/密码）
5. 升级到 1.0.1（版本/构建注入一致，输出差异）
6. 数据库 schema 兼容迁移（真实 SQLite + 真实 `deploy/migrate.py`：补表/补列/幂等/dry-run）
7. `backup` / `restore`（含无效归档校验失败、恢复后健康失败自动回退）
8. 升级失败自动回滚：数据库迁移失败
9. 升级失败自动回滚：新版本健康检查失败
10. 仅 x86_64：强制 aarch64 被拒绝（v2.0.1 移除 aarch64 支持）
11. 离线与 Docker 错误路径（清晰报错，不强行联网）
12. 卸载（默认保留数据/证书/备份，不卸载系统包）
13. 卸载后重新安装（复用保留的 data_dir 与端口）
14. 彻底卸载 `--purge`（确认保护与清理）
15. 全新品牌干净安装、默认路径、管理员状态与升级保留（T44 重写）：干净 sysroot 中默认 `/opt/sulan-ndr` 安装、`/opt` 仅 `sulan-ndr`、证书/`.secret`/SQLite 生成、初始管理员 `must_change_password=1` 且 doctor 不误报 E-04；升级后 `data/.secret`/证书/管理员摘要保持不变、初始管理员仍须首登改密、安装目录与 release 全树零 pyc、文件名+文本零旧品牌残留、`/opt` 仅新品牌目录（旧品牌自动迁移能力已移除，不再作为现有功能断言）。
16. 真实 WebSocket 升级与鉴权（release `requirements.lock` 固定 `websockets==15.0.1`、发布 wheelhouse 含纯 Python wheel、真实 uvicorn + 发布 wheel 导入断言、无效 ticket 原始 Upgrade 返回 101 后 close 4401、`--ws none` 负向自检断言应用返回 404；探针后发布目录与干净实例 `/opt` 均零 pyc）
17. 在线安装 Python 依赖进度（T66）：新增 `deploy/lib/pip_progress.py` 纯标准库进度辅助，对 mock `pip` 流式输出 Collecting/Downloading/Using cached/Installing collected packages/Successfully installed 关键行、阶段与递增计数，验证 `--progress-bar off`（非 TTY）/`on`（TTY）、开始目标计数 13 有效依赖行 / 36 lock 固定版本、完整 stdout+stderr 唯一写入部署日志且终端不回显原始条形块、失败保持真实退出码 7 并在终端输出错误与日志末尾 20 行（日志不重复）、无输出正常退出、非 UTF-8/超长行容错、发布与安装目录含可执行 helper、零 pyc。
18. 系统内离线升级（T75/T72）：`deploy/offline_upgrade_helper.py` 与 `sulan-ndr-offline-upgrade.path/service` 单元安装产物、helper 仅标准库/语法/权限与 SHA 断言、systemd path/service 模板内容（`UMask=0022`）、mock systemd `enable --now sulan-ndr-offline-upgrade.path`、helper 自测 `verify_offline_upgrade.py` **PASS=115**（成功/回滚/失败/脱敏/日志截断/校验拒绝/并发串行/release edition 合法包与 bogus 拒绝等）、卸载清理 path 单元与触发文件、旧发布包无助手/无单元兼容安装、`umask 077` 安装后 release 树 755/可读回归、零 pyc 断言；T72 另在发布包清单断言 `RELEASE.json edition=release` 且不含 `backend/app/seeds`、`demo_pcap.py`、`scripts/seed_demo.py`、`scripts/smoke_backend.py`。

**T55 最终干净运行结果（2026-12-15）**：对最终 `dist/sulan-ndr-1.0.0-offline-all.tar.gz`（构建号 **`1.0.0.20261215112738.nogit`**，81,306,851 B / SHA-256 `a77cdfeea6a8bc4a2d696ca966185dba45611e5106b3dd1d0f85d735a7d34859`；其余四包见 §11 表）运行 `verify_deploy.sh --bundle ...`，**17 段 PASS=387 / FAIL=0，退出码 0**；探针安装器对最终 `sulan-probe-1.0.0-linux-x86_64.tar.gz` 运行 **PASS=121 / FAIL=0**。断言覆盖：第 2/5 节双架构 wheelhouse 各 36 wheel（含 `websockets 15.0.1`、`cryptography` 等）与离线 pip dry-run、零 pyc、零旧品牌、管理员摘要保留、doctor E-04；第 15 节全新品牌干净安装/默认路径/升级保留（含 T59 新增 25 条断言：已改密+删键升级 1.0.2 不回写、待改密+键缺失升级 1.0.3 不生成新口令与隔离真实登录探针）；第 16 节真实 uvicorn WebSocket Upgrade/鉴权与 `--ws none` 负向自检及探针后零 pyc。本地门禁：后端 pytest **957 项全部通过**、冒烟 **88/88**、前端 `tsc` 0 错误 / Vitest **46 文件 384 用例** / 构建成功。T55 最终包已在真实 openEuler 24.03 主机升级并完成 AI/静默时段/本地语音/主机横幅/部署指南/探针真机/Playwright 验收，见 §14.2 与 `docs/DEPLOYMENT_VERIFICATION.md`。历史时点：T44 最终包 PASS=362（861 passed）；T43 PASS=336；T59 临时包 PASS=387。

**T59 修复与当前源码隔离验证（2026-12-15）**：`install.sh upgrade` 现保留用户已删除的 `NDR_INITIAL_ADMIN_PASSWORD` 语义（不再生成/回写；已有管理员时保留已有值且不重置口令；首登未改密且键缺失仅告警、不生成新口令）。`verify_deploy.sh` 第 15 节新增 25 条断言（已改密+删除键升级 1.0.2、待改密+键缺失升级 1.0.3，配合隔离真实登录探针），对含该修复的临时离线包（构建号 `1.0.0.20261215071739.nogit`，不覆盖 `dist/`）运行结果为 **17 段 PASS=387 / FAIL=0**。`dist/` 最终五包与真实主机复验已由 T55 统一重建/执行并回填（见上文 T55 最终记录与 `docs/DEPLOYMENT_VERIFICATION.md`）。

**T64/T65 隔离验证（2026-12-15）**：发布包切换为五 ZIP（仓库根 `releases/`：`sulan-ndr-<ver>-linux-{x86_64,aarch64}.zip`、`sulan-probe-<ver>-linux-{x86_64,aarch64}.zip`、`sulan-ndr-<ver>-offline-all.zip`）+ `SHA256SUMS`；`verify_deploy.sh` 对 ZIP 先做 `sha256sum` 校验与 `python3 -m zipfile` 解压，再执行 17 段（1–16 节 + 2b）。T64 期间修复两项验证自身缺陷：`src/docs/TLS_DECRYPTION.md` 第 3 行旧品牌文案改为「溯澜 NDR」；`verify_deploy.sh` 的 ZIP 字节码清单断言方向写反（`release_zip.py has-pyc` 返回 0=干净，已改为返回 0 时 PASS）。对最终 `offline-all` ZIP 的 17 段实测结果、发布安全扫描与探针安装器 `verify_probe_install.sh` **PASS=145 / FAIL=0**（ZIP 含独立 `install-probe.sh --bundle` 安全解压、mock HTTPS 中心 + sysroot、安装/升级后 `app/LICENSE` 校验）见 `docs/DEPLOYMENT_VERIFICATION.md` T64 节与 `docs/RELEASE_SECURITY_CHECK.md`。后端全量 pytest **957 项通过**（0 failed/error/skipped，退出码 0）；前端 `npm run typecheck` 0 错误、Vitest **47 文件 / 390 用例通过**、`npm run build` 成功。T65 后续主机监控修复：`HostTab`/`HostMonitorPage`/`Dashboard` KPI 行改为 `grid-cols-2 md:grid-cols-3 2xl:grid-cols-6`（1440 宽度不再挤窄），`hostMonitorCharts.ts` `BASE_GRID.right=34`（网络/磁盘 I/O 图表同步），并新增 3 个 `grid.right>=32` 断言。**T64 终建结果**：最终构建 `1.0.0.20261215132704.nogit`（在 MPL-2.0 许可落地后，实机升级发现安装目录缺 `LICENSE`，已修复 `install.sh copy_release_payload()` 与 `install-probe.sh` staging，补齐 `RELEASE.json license=MPL-2.0` 与安装/升级后 LICENSE 断言，并修正 `verify_deploy.sh` 中 `MPL2_SHA` 定义顺序导致的 `unbound variable`，随后重新构建五 ZIP）；对最终 `offline-all.zip` 运行 `verify_deploy.sh` **17 段 PASS=418 / FAIL=0（exit 0）**，`verify_probe_install.sh` **PASS=145 / FAIL=0**，发布敏感扫描 10 标签全部 PASS、0 违规（files 324/243/850）；真实主机升级 release `1.0.0-20261215-132902` 验收通过（详见 `docs/DEPLOYMENT_VERIFICATION.md` T64 节）。

**T66 在线安装依赖进度与最终重建（2026-12-15）**：`install.sh prepare_python_env` 的在线分支改为调用 `deploy/lib/pip_progress.py`（`python3 -B`，纯标准库）；离线分支保持不变。终端实时显示 `[pip]` 关键行与 `[pip 进度]` 状态（阶段/已发现/已下载/已安装/当前/耗时），开始打印 requirements.txt 有效依赖 13 个与 requirements.lock 固定版本 36 个，并说明 pip 按实际解析安装、不虚报百分比；非 TTY 自动传 `--progress-bar off`，TTY 传 `--progress-bar on`（原始进度条块只写日志、不刷屏）。pip 原始 stdout/stderr 逐字节唯一写入本次部署日志；失败保留真实 pip 退出码（安装整体按退出码 1 退出）并在终端打印 `[pip] ERROR…`、`[pip 失败] pip 退出码 N`、失败指引与日志末尾 20 行（仅终端，不重复写日志）；成功输出 `[pip 完成]` 摘要；pip 无输出时也正常完成。辅助脚本随包发布并在 `copy_release_payload`/管理文件/安装目录保留 755 权限；Windows 下仅用于测试时对 shebang 脚本的命令适配不影响 Linux 真实 venv。新增 verify 第 17 节 75 条断言（在线成功/失败/无输出、TTY 与非 TTY、真实 Python 子进程退出码与异常字节、发布/安装目录 helper 与零 pyc）。重建五 ZIP：构建 **`1.0.0.20261215142428.nogit`**，大小与 SHA-256 见 §11 表；`verify_deploy.sh` 对最终 `offline-all.zip` 运行 **18 段（1–17 + 2b）PASS=493 / FAIL=0（exit 0）**；`verify_probe_install.sh` **PASS=145 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（双架构各 36 wheel）；发布扫描 10 标签全部 PASS、0 违规（files 325/243/851）；后端/前端/冒烟本轮未改代码，沿用 T64 实测 957 passed / 47 文件 390 用例 / 88 checks。**旧实验主机 `192.0.2.138` 已由用户取消：T66 未执行任何主机部署/升级，不以其作为 T66 证据**；T66 变更未在真实 Linux 主机实机验证（在线公网 pip 与真实 TTY 进度亦未实机验证）。

**T75 系统内离线升级与最终重建（2026-12-16）**：部署侧新增 root 助手 `deploy/offline_upgrade_helper.py`（纯 Python 3.11 标准库）、systemd path/service 模板与安装/卸载集成；后端队列 API 由 T74 提供（`/api/v1/system/upgrade/offline*`，见 `docs/modules/system.md` §18.7）。`verify_deploy.sh` 新增第 18 节（helper 自测 109 项 + 安装/卸载/旧包兼容断言，不弱化既有 18 段）。重建五 ZIP：构建 **`1.0.0.20261216003137.nogit`**，大小与 SHA-256 见 §11 表；`verify_deploy.sh` 对最终 `offline-all.zip` 运行 **19 段（1–18 + 2b）PASS=661 / FAIL=0（exit 0）**；`verify_probe_install.sh` **PASS=145 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（双架构各 36 wheel）；发布扫描 10 标签全部 PASS、0 违规（files 333/246/865）；T75 定向回归：core + system 离线升级 + intel **136 passed（收集 136、退出码 0）**；后端全量 957 / 前端 47 文件 390 用例 / 冒烟 88 为 T64/T65/T55 最近全量实测（T75 未改业务代码）。**旧实验主机 `192.0.2.138` 已由用户取消：T75 未执行任何主机部署/升级**；真实 systemd path 触发与真机离线升级尚未验证。

**T72 release edition、权限与探针 ZIP 修复（2026-12-16）**：离线升级后端（`offline_upgrade.py`）与 root 助手（`offline_upgrade_helper.py`）的 edition 白名单均补入 `release`（原缺导致正式包 422 `EDITION_INVALID`）；修复系统内升级以 root/UMask 0027 创建新 release 后 `ndr` 用户无法进入（`CHDIR Permission denied`）：`install.sh prepare_release` 显式 `chmod 755` releases/release 与 `chmod -R u+rwX,go+rX <release>`，`sulan-ndr-offline-upgrade.service.in` 改 `UMask=0022`；`/api/v1/distributed/probe-deploy-info` 包名/命令模板由 `.tar.gz` 更正为 `.zip`（`python3 -m zipfile -e`），与 `releases/` 一致；`verify_deploy.sh` 新增 18.1 UMask 断言、18.5 `umask 077` 权限回归与 mock `chmod` 记录、发布包去演示断言。T72 最终门禁：19 段 **PASS=680 / FAIL=0**、探针 **PASS=150**、后端全量 **1023 passed / 31 deselected（重复 wrapper 去重）/ 0 failed/error/skipped**、前端 **63 文件 497 用例**、冒烟 **88/88**；构建 **`1.0.0.20261216033959.nogit`**，五包大小/SHA 见 §11；新主机 `203.0.113.10` 实机升级与浏览器系统内升级验收通过（详见 `docs/DEPLOYMENT_VERIFICATION.md` T72 节）。
历史记录：2026-12-15 T21 基于 T21 最终 `dist/` 包运行结果为 **PASS=293，FAIL=0**（15 个段落，构建号 `1.0.0.20261214181252.nogit`；当时 `dist/` 包版本为旧品牌之前的产品名，现已由 T42 清理）。

T20 验收时点的历史记录：**PASS=253，FAIL=0**（基于当时修复后的 `install.sh`、`verify_deploy.sh` 与 `dist/` 离线包；同步修正了 SQLite 表数 57→58、安装摘要不回显初始管理员口令等三处过期断言）。T21 在该基础上追加了上述载荷/nginx/生产安全断言并对最终包复跑。
T33 发布修复（补充运行依赖 `requests` 与传递依赖、修复 `python -m probe` 语法错误）后重建 wheelhouse 与 `dist/`，并对最终 `offline-all` 包重新运行 `verify_deploy.sh`；该次运行的精确 PASS/FAIL、最终构建号、包 SHA-256 与真实 openEuler 24.03 主机验证记录统一见 `docs/DEPLOYMENT_VERIFICATION.md`（同版本脚本 15 个段落，mock 环境）。

验证过程中修复的部署问题：`deploy/lib/common.sh` 新增 `posix_path()`，在 `install.sh` 的离线包/备份归档 tar 读取与解包处把 `C:/...` 形式的 Windows 盘符路径转为 POSIX 路径（MSYS 下 GNU tar 会把 `C:` 误判为远程主机导致 restore 解包失败；原生 Linux 无 `cygpath` 时原样返回）。T41 实机迁移发现并修复：`install.sh` 的 `migrate_legacy_install_if_needed` 以 root 用 `cp -R` 复制旧安装会丢失 `ndr:ndr` 属主，导致迁移后服务以 `User=ndr` 无法读取 600 的 `deploy/certs/server.key` 而健康检查失败、回滚后旧服务同样无法启动；已将迁移/外部数据/外部证书/迁移备份/回滚恢复共 5 处复制改为 `cp -a` 保留属主与权限（并在实机验证中恢复了受影响旧安装的属主后重跑成功）。T43 生产 WebSocket 断连根因与修复：发布 `requirements.txt`/`requirements.lock`/双架构 `wheelhouse` 均缺少 WebSocket 服务端实现库（`websockets`/`wsproto`），uvicorn 0.57.0 将 Upgrade 当作普通 HTTP 导致应用回退 404，前端顶栏持续显示“重连”与“实时连接已断开，正在重连…”。已增加 `websockets>=15.0,<16.0`、lock 固定 `websockets==15.0.1`、双架构 wheelhouse 各 33 wheel（加入 `websockets-15.0.1-py3-none-any.whl`）；`verify_wheelhouse.py` 默认按 lock 双向精确校验；`core/ws.py` 在 `/api/v1/health` 加性暴露 `components.websocket.server`（implementation/version/available）；`install.sh` 发布目录补复制 `backend/requirements.lock`；`verify_deploy.sh` 新增第 16 节真实 WebSocket 探针（含 `--ws none` 负向自检）。T44 最终发布收口：删除旧品牌自动迁移与 `NDR_LEGACY_*` 兼容常量；运行/构建/测试全链路 `PYTHONDONTWRITEBYTECODE=1`（systemd 单元、Windows bat、Docker entrypoint/compose、构建与 release 脚本），`scripts/build-release.sh` 构建前清理 `__pycache__/*.pyc` 并在暂存/打 tar 时断言零 pyc，`install.sh` venv/pip 使用 `--no-compile` 并在发布目录清 pyc；`verify_deploy.sh` 第 2/5/15/16 节新增零 pyc、零旧品牌残留、管理员摘要保留与 E-04 告警断言，第 15 节重写为全新品牌干净安装/默认路径/升级保留（旧品牌自动迁移不再作为能力存在）；`install.sh doctor` 新增 E-04 只读告警（`must_change_password=0` 且 `ndr.env` 含初始口令行）；修复 `logs` 域 UDP 与 TCP 共用同一数值端口（如 5514）被误判 `port_in_use` 的缺陷（`ListenerManager._check_port` 区分传输类型，新增 `test_udp_and_tcp_can_share_same_port`）；T44 主机将旧品牌自签证书备份后重签为 `CN=sulan-ndr`，清除历史编译缓存与旧品牌残留。T58 将 `cryptography==51.0.1`/`cffi==2.1.1`/`pycparser==3.12` 纳入 lock 与双架构 wheelhouse（各 36 wheel），并通过离线 pip dry-run 与 `verify_wheelhouse.py --lock` 校验。T52/T55 探针部署修复：安装器将创建/复用专用用户提前到注册与 `chown -R` 之前（原顺序在真实主机导致 chown 失败并回滚，mock `chown` 现校验用户存在）；systemd 单元 `ExecStart` 改为 `/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`（原由 venv python 直接执行 shell 脚本导致崩溃循环），`StartLimitIntervalSec`/`StartLimitBurst` 移至 `[Unit]`；`run_probe.sh` 设置 `NDR_DATA_DIR=${NDR_DATA_DIR:-$PROBE_DATA_DIR}`，使后端 `.secret` 写入探针数据目录而非回退临时密钥；安装器测试断言增至 121 条。T55 按当前源码重建最终五包（中心三架构 + 探针双架构），在真实主机完成升级、新功能验收与单探针真实安装/上报/卸载。 T72 修复：release edition 白名单两处（后端离线升级校验、root 助手）补入 `release`；系统内升级新建 release 归属/权限（install.sh `prepare_release` chmod 755 + 递归 `u+rwX,go+rX`，离线升级 service `UMask=0022`）；`probe-deploy-info` 与 `releases/` 统一为 `.zip`；发布构建剥离演示 seeds/demo_pcap/seed_demo/smoke 并写入 `edition=release`。

### 14.2 未验证边界（必须知悉）

> **目标主机说明（2026-12-15）**：旧实验主机 `192.0.2.138` 已由用户取消，后续不再对其执行任何操作、不以其作为新任务的验证证据；以下 T33/T41/T43/T44/T55/T64 实机记录仅作历史沿革保留。T66 仅完成本地构建与隔离验证，未升级实机；新正式目标主机的预检与部署另行记录。 **T72 新主机验证**：`203.0.113.10`（`198.51.100.20`）为 openEuler 24.03 LTS-SP4 x86_64，T72 完成部署升级、系统内离线升级、firewalld 及新功能 Playwright 验收，以 `docs/DEPLOYMENT_VERIFICATION.md` T72 节为准；旧主机记录保留为历史。
- **真实 openEuler 24.03 LTS（x86_64）已由 T33/T41/T43/T44/T55/T64 实机验证**（192.0.2.138，openEuler 24.03 LTS-SP2）：原生 systemd 离线安装/升级、真实 TLS/uvicorn、`/api/v1/health|ready|version`、HTTPS 安全响应头与登录页、首登强制改密、主机监控、`firewalld` 放通 9443/tcp 与 5514/udp+tcp、监听端口与目录权限均已在真实主机核对；T41 历史完成旧品牌安装到溯澜 NDR 的实机迁移与新功能接口验收（GeoIP 内置库、IPS/AV 内置特征库、国产防火墙预设、2FA 与 3 次失败后验证码）；T43 修复生产 WebSocket 并验证健康报告 `websocket.server={implementation:websockets, version:15.0.1}`、原始无效 ticket Upgrade 返回 101 + close 4401、认证 wss `ping/pong` 与连接计数、Playwright 总览页无重连横幅。**T44 最终实机验收**：升级到最终构建 `1.0.0.20261215053620.nogit`（release `1.0.0-20261215-053931`，自动备份 `pre_upgrade_1.0.0_20261215-053931.tar.gz`），systemd active/enabled；`/health` 200 且 capture `ready=true`（真实旁路任务 #1 running/on_boot，ens192 持续收包）、WS `websockets 15.0.1`；`/ready`、`/version` 200；HTTPS 标题「溯澜 NDR」、CSP/HSTS 等安全头、静态资源 `immutable` 缓存、`/docs` `/redoc` `/openapi.json` 全部 404；原始无效 ticket Upgrade 101 + close 4401、认证 wss `ping/pong`、连接计数 0→1→0；**真实 E-05 Syslog**：同时创建 `syslog_udp` + `syslog_tcp` 绑定 0.0.0.0:5514（UDP/TCP 独立监听修复生效），收到并解析 UDP RFC3164（critical）与 TCP CEF（high），计数与最近接收时间正确，删除源后端口释放且无残留；**T47 采集**：升级重启后任务按 `on_boot` 自动恢复并真实收包；隔离实例验证首次自动创建默认旁路采集（`.capture_auto_created`）、重启恢复、`restart_policy=none`/人工暂停不自动恢复且健康如实降级 `no_live_task`；**Playwright**：登录临时管理员后遍历 9 个页面（`/dashboard`、`/system/host`、`/capture`、`/logs`、`/about` 5 个控制台页面与 4 个大屏）无 error banner/console/pageerror，控制台页 `实时连接：实时`、无重连横幅、WebSocket 已建立；4 主题（玄青曜黑/皓月霜白/鎏金玄夜/青岚碧影）切换即时生效且刷新保持，截图 `output/capture/t44-*.png`；证书已重签 `CN=sulan-ndr`（SAN 含 `192.0.2.138`，旧证书备份校验后删除）；`ndr.env` 已删除失效初始口令（doctor PASS=22 WARN=0 FAIL=0）；`admin` 行摘要与升级前一致（`must_change_password=0` 未改）；安装树零 pyc、主机文本扫描零旧品牌。证据见 `docs/DEPLOYMENT_VERIFICATION.md`。虚拟化主机 psutil 温度/风扇传感器不可用（响应中如实标记降级）。
- **T55 最终实机验收**：192.0.2.138 从 T44 构建升级到 **`1.0.0.20261215112738.nogit`**（release `1.0.0-20261215-112926`，自动备份 `pre_upgrade_1.0.0_20261215-112926.tar.gz`；旧 release `1.0.0-20261215-112424` 保留；其余旧 release/备份清理），`ndr.env` 不再回写已删除的 `NDR_INITIAL_ADMIN_PASSWORD`，`ndrctl doctor` PASS=22/WARN=0/FAIL=0，systemd active/enabled，health/ready/version 200，证书 `CN=sulan-ndr`，`admin` 行摘要前后一致（`must_change_password=0` 未改）、`/opt/sulan-ndr` 全树零 pyc、`/tmp` 清理干净。**T55 新功能验收**（临时账号/数据全部清理，审计保留）：AI 服务商未勾 `allow_private` 时 422 SSRF 拒绝；勾选后新增本机 OpenAI 兼容 mock 服务商（`http://192.0.2.138:18080/v1`）201、测试连接 200（17.3ms）、设为默认，告警详情「AI 研判」预填 `alert_triage/alert` 并真实生成 `is_fallback=false` 洞察（verdict suspicious、confidence 0.82），事件详情预填 `incident_triage/incident`；删除服务商/洞察后恢复本地规则降级（`is_fallback=true`）；静默时段编辑器保存 `18:06–20:06`/Asia/Shanghai/high 后刷新保持，`normal` 播报被抑制（`quiet_hours`）而 `high` 放行，测试后精确恢复原设置；路由静默开始/结束为 `type=time`，时区/优先级控件可用；本地语音面板枚举 3 个音色、音色/语速 1.3/音量 0.5 持久化、试听无服务端 TTS 请求，禁用 `speechSynthesis` 时显示降级提示；主机监控显示「部分主机监控指标不可用（降级运行）」并列出传感器提示；`/distributed` 部署指南展示 `probe-deploy-info`（包名/命令/要求/复制按钮/x86_64·aarch64 切换）。**探针真机**：使用最终 `sulan-probe-1.0.0-linux-x86_64.tar.gz` 与 `--ca-cert` 安装 `t55-probe`（接口 ens192）成功，systemd active、enroll 成功、中心节点 online 且心跳刷新、ens192 live 采集上报（中心近 24h 探针入库 82 批/53 条/150.4 KB、积压 2/丢弃 0、`capture_packets`/`sent_count` 持续增长），验收后 `uninstall --purge` 清除单元/程序/用户/数据，中心节点/临时令牌/临时事件/临时广播/临时账号与 tokens 清理，admin 摘要保持 `17bb951b...bcec79` 不变。Playwright 无头 Chromium 对最终构建 6 个页面（dashboard/distributed/system host/capture/logs/ai providers）无 console/page 错误、无重连横幅；功能交互与最终截图见 `output/capture/t55-*.png` 与 `docs/UI_QA.md`。证据见 `docs/DEPLOYMENT_VERIFICATION.md`。
- **T64 最终 ZIP 实机验收**：192.0.2.138 以最终仓库根 `releases/sulan-ndr-1.0.0-offline-all.zip` 与 `SHA256SUMS` 执行远端 `grep offline-all SHA256SUMS | sha256sum -c -` 校验 → `python3 -m zipfile -e` 解压 → 解压顶层 `bash install.sh upgrade --bundle /tmp/t64_release3/sulan-ndr-1.0.0-offline-all.zip --yes` 退出码 0，新 release `1.0.0-20261215-132902` 生效（构建 **`1.0.0.20261215132704.nogit`**，自动备份 `pre_upgrade_1.0.0_20261215-132902.tar.gz`，旧 release 共 5 个保留）。验收：systemd active/enabled；`/health` 200（ok/capture ready=true/websocket 15.0.1/db ok）、`/ready` 200、`/version` 返回新构建；HTTPS `/` 200 且 HSTS/CSP 等安全头与 `cache-control: no-cache` 正常；前端 `index-bQJB1hld.js` + `index-CuZ1C53V.css` 且 meta `ndr-build` 一致；`/opt/sulan-ndr/current/RELEASE.json` 为 `build=1.0.0.20261215132704.nogit`、`release=1.0.0-20261215-132902`、`license=MPL-2.0`；`current/LICENSE` 存在且 SHA-256 为 `fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85`（16,726 字节、373 行）；`admin` 行摘要升级后为 `[已脱敏]`，与本次 `pre_upgrade` 备份 DB 计算值一致（`must_change_password=0`、`role=admin`、`is_active=1`、`token_version=3`、users_total=2）；`doctor` PASS=22/WARN=0/FAIL=0；`ndr.env` 无初始口令键；零 pyc/零旧品牌；`/api/v1/health` 200（`websockets 15.0.1`、capture `ready=true raw_capture=true simulated=false receiving=true`）、`/ready`、`/version` 均 200；HTTPS 安全头与 `meta ndr-build` 一致；远端 `/tmp/t64_release3`、健康检查临时文件与 digest 临时目录已删除。**历史时点**：更早的 T64 构建曾在同一主机执行临时用户登录/API/WS 回归（401/200/201、认证 wss 连接 1→2→1 与 ping→pong、无效 ticket 101+close 4401）及 Playwright 复验 `/dashboard`、`/capture`、`/system/host`（1920/1440）无 console/page 错误与横向溢出（截图 `output/capture/t64-final-*.png`）；最终终包变更仅为 LICENSE 复制与安装器修复，未重跑临时账号/WS/Playwright。T64 未重新在主机安装 ZIP 版探针（探针 ZIP 仅 mock/sysroot 145 断言验证；真实探针安装证据为 T55 tar.gz 版），详情见 `docs/DEPLOYMENT_VERIFICATION.md` T64 节。
- **T74/T75 系统内离线升级已在 T72 真实主机验证**：新主机 `203.0.113.10`（`198.51.100.20`）已部署并从既有 release 升级到 T72 最终构建，控制台 `/system/upgrade` 真实上传正式离线 ZIP 完成系统内升级（H→最终构建），作业 queued→validating→upgrading→restarting→succeeded、服务重启后自动恢复、备份/旧版保留/审计/临时上传清理均实测；同时验证了 T74/T75 队列 API 与 root 助手/systemd path 单元（helper 自测 115 项、verify 19 段 PASS=680）。仍未验证：真实 Linux 主机跨 release 直接由 path 单元而非控制台触发、aarch64、Windows 符号链接条目。旧实验主机 `192.0.2.138` 已取消。
- **未在真实 Docker 守护进程上构建/运行**：Docker 模式通过脚本参数与 compose 配置断言验证，未执行真实 `docker build` / `docker compose up` / 镜像导出加载。
- **aarch64 未在真实 ARM 主机运行**：仅验证脚本按强制架构选择 aarch64 wheelhouse 并完成 mock 安装流程。
- **旧品牌安装自动迁移已移除（T44）**：T41 曾在真实 openEuler 24.03 主机完成一次旧品牌安装到溯澜 NDR 的迁移（历史记录保留于 `docs/DEPLOYMENT_VERIFICATION.md`）；T44 最终清理已删除 `NDR_LEGACY_*` 与迁移函数，当前版本**不提供**旧品牌自动迁移能力（包括 Docker 旧项目迁移）。遗留旧品牌安装需备份后全新安装或人工迁移，本条不再作为能力声明。
- 全页面逐项 CRUD/表单自动化浏览器交互仍未全部完成：T44 用 Playwright 无头 Chromium 自动登录临时管理员后遍历 9 个页面（`/dashboard`、`/system/host`、`/capture`、`/logs`、`/about` 5 个控制台页面与 4 个 `/screen/*` 大屏）并完成外观页主题切换/刷新流程，断言无错误横幅、无 console/page 错误；控制台页面 `实时连接：实时`、无「实时连接已断开，正在重连…」横幅、WebSocket 建立成功；四套主题切换生效且刷新保持（截图 `output/capture/t44-console-dashboard-1920.png`、`output/capture/t44-theme-*-appearance-1920.png`、`output/capture/t44-screen-*-1920.png`、`t44-host-monitor-1920.png`、`t44-capture-1920.png`、`t44-about-1920.png`）。各业务页面的逐项 CRUD/表单交互回归仍未全部在实机浏览器自动化覆盖；**T55 已在最终构建上自动化验证登录、AI 服务商/引导/预填/研判（含本机 mock）、静默时段保存与抑制、路由静默字段、本地语音面板/持久化/降级提示、主机监控降级横幅、部署指南及 6 页面无报错/无重连横幅**，并保留功能交互截图 `output/capture/t55-*.png`。仍未验证真实远程 AI 服务、真实防火墙/IM/SMTP/在线特征库/公网 GeoIP 升级源、真实 aarch64 硬件、真实 Docker 与多探针并发/断网续传。 T65 主机监控 KPI 响应式与图表右侧留白修复由 typecheck/Vitest 47 文件 390 用例与生产构建门禁覆盖，未单独在实机浏览器逐页复扫。 **T72 已在真实主机最终构建上完成 Playwright 38 项检查（UI 31 次截图/30 个唯一文件，连同升级流程共 42 张 `output/capture/t72-*.png`）**：管理员登录/WebSocket 连接/无重连横幅/无 console·page 错误、设置页 response/host 环境门控引导与锁定、内置升级源列表/禁删/编辑锁定/测试/立即升级弹窗、探针部署指南 `.zip`、IOC 3 内置源/禁删/探测、release 采集弹窗无 demo 选项、AI 降级、2FA、静默时段、关于页 release、升级页支持/不支持状态、1366/1440/1920 三视口无横向溢出、4 主题应用与刷新持久化；并真实通过升级页上传正式离线包完成系统内升级（确认弹窗、进度、重启恢复、成功结果）。其余业务页面的逐项 CRUD/表单自动化仍未全覆盖。

## 15. 实机验收步骤（首次部署）

```bash
# 1) 校验离线包
sha256sum -c SHA256SUMS
# 2) 安装（离线）
sudo bash install.sh install --offline --bundle sulan-ndr-1.0.0-offline-all.zip --yes
# 3) 体检
ndrctl doctor; ndrctl status
# 4) 验证服务与版本（自签证书加 -k）
curl -k https://127.0.0.1:9443/api/v1/health
curl -k https://127.0.0.1:9443/api/v1/version
# 5) 登录控制台改密，确认 dashboard/采集/日志源页面可用
# 6) 演练：备份 → 升级/恢复 → 回滚 → 卸载重装
ndrctl backup && ndrctl restore --latest --yes
# 7) 检查 systemd 与日志
systemctl status sulan-ndr --no-pager
journalctl -u sulan-ndr -n 100 --no-pager
```

T72 实机验收补充：新主机按上述 ZIP 流程部署/升级后，管理员登录 `https://<主机>:9443/` → 「系统升级」页上传正式 offline-all ZIP 与 SHA-256 完成系统内离线升级（二次确认、自动重启恢复、成功/失败/回滚状态），并用 `ndrctl doctor`、firewalld 9443/5514、`/api/v1/health|ready|version` 与审计核对；详细记录见 `docs/DEPLOYMENT_VERIFICATION.md` T72 节。

## 16. 故障排查

- 先执行 `ndrctl doctor`，按其输出逐项检查（系统版本、架构、venv、install.json 与 current 一致性、证书/私钥权限与有效期、ndr.env、健康/版本、磁盘、wheelhouse）。
- 启动失败：`systemctl status sulan-ndr`、`journalctl -u sulan-ndr -n 200 --no-pager`，确认端口占用（`ss -lntup | grep 9443`）与证书路径。
- 离线安装报 wheel 不匹配：确认目标机 Python 为 3.11、`deploy/wheelhouse/<arch>` 对应 `uname -m`，并运行 `deploy/wheelhouse/verify_wheelhouse.py`。
- 后台日志：`ndrctl status` 与 `journalctl -u sulan-ndr`；升级/恢复失败时按输出提示使用 `backups/` 中的 `pre_upgrade_*` / `pre_restore_*` 归档处理。
- 退出码含义见 §4；退出码 5 表示自动回滚后仍不健康，需要人工修复后重试。
- 探针安装/启动失败：查看安装器回滚输出与 `journalctl -u sulan-probe -n 200`；确认探针包架构与 `uname -m` 一致、`--center` 为根地址（`https://host:port`，不带 `/api/v1`）、TLS 证书 SAN 与 `--ca-cert` 正确、到中心 9443/tcp 可达；真实抓包回退演示时检查 `--interface`、`CAP_NET_RAW` 与网卡是否存在。若 `ExecStart` 报 Python `SyntaxError` 或 journal 出现 `Unknown key name 'StartLimitIntervalSec'`，说明使用了旧探针包/旧单元，请使用 T55 修复后的包并按 `docs/modules/distributed.md` 核对 unit；若日志出现 `cannot persist secret key`，检查 `run_probe.sh` 是否设置了 `NDR_DATA_DIR` 且数据目录归属 `sulan-probe`。

## 17. 相关文档

- `deploy/README.md`：部署目录与资源索引。
- `deploy/probe/README.md`：分布式探针部署。
- `deploy/certs/README.md`：TLS 证书替换与生成说明。
- `docs/ARCHITECTURE.md`、`docs/API.md`：系统架构与接口契约。
- 根 `README.md`（由最终集成维护）汇总安装入口与文档导航。

## r15 事件进程与采集背压环境变量（生产 release 默认）

| 变量 | 默认 | 说明 |
|---|---|---|
| `NDR_EVENT_WORKER` | production+release: `1` | `1` 启动独立事件处理子进程（父进程采集/写端/API）；`0` 回退单进程；其它环境默认 `0`。 |
| `NDR_EVENT_MAX_BATCH` | production+release: `1024`；其它: `256` | 事件批大小，显式值优先。 |
| `NDR_APP_PERSIST_ASYNC` | production+release: `1` | 应用识别注解后台线程批量写入；`0` 同步写入；测试/开发默认关闭。 |
| `NDR_APP_PERSIST_SKIP_NO_MATCH` | `0` | 仅诊断；`1` 跳过 no_match 注解更新（默认保留合同）。 |
| `NDR_CAPTURE_GROUP_CHUNKS` | `64`（1..512） | 实时 writer 组提交 chunk 数。 |
| `NDR_CAPTURE_CHUNK_PACKETS` | `200`（10..100000） | 实时采集每 chunk 包数。 |
| `NDR_CAPTURE_BACKPRESSURE_RATIO` | `0.5`（0..0.95） | writer 队列高水位比例；达到后采集暂停至低水位，`0` 关闭背压。 |
| `NDR_DASHBOARD_WARM_MAX_FLOWS` | `5000000` | 启动 24h 快照预热的 max(flows.id) 上限，超过则跳过。 |
| `NDR_DASHBOARD_SNAPSHOT_AUTOREFRESH_MAX_BUILD_S` | `30` | 单次快照构建超过该秒数后不再注册/保留主动后台刷新。 |
| `NDR_DB_PREPARE_THRESHOLD` | `5` | psycopg 自动 prepare 阈值；`none`/空禁用。 |
