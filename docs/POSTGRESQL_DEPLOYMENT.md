# 溯澜 NDR PostgreSQL / TimescaleDB 部署与迁移

> 适用范围：原生安装器自动准备数据库、离线 wheelhouse、备份恢复、安装升级迁移。运行时 ORM/连接层及 hypertable 由应用存储层实现；部署脚本不把计划写成已验收事实。
> 证据边界（2026-12-18）：Windows 宿主 + 本地 PostgreSQL 16.2（无 TimescaleDB 扩展）完成真实 pg_dump/pg_restore、数据搬迁和严格回滚；本任务的 apt/dnf/systemctl 自动安装只在状态机假命令环境验证。**未在真实 Linux/openEuler 主机执行包安装或整机升级**，详见 §9。

## 1. 最终形态与职责

- 运行时数据库为 PostgreSQL，应用 URL 使用 `postgresql+psycopg://`。旧 SQLite 文件是升级搬迁源或历史备份，不是新运行时主库。
- 时序表由 TimescaleDB 管理；生产 `NDR_TSDB_ENABLED=1` 需要已安装并预加载 `timescaledb`。普通 PostgreSQL 可用于搬迁/回滚预演，但不算启用时序能力。
- **职责边界**：`deploy/postgres_install.py` 只准备软件包、新建空数据目录（仅本次新装）、服务及 `shared_preload_libraries`；`deploy/postgres_setup.py` 创建专用角色/数据库并执行一次超级用户 `CREATE EXTENSION`；应用初始化/迁移负责 hypertable、复合主键、压缩与保留策略。
- 数据库口令/连接串不进入 argv、不在日志回显，只读/写权限 600 的 `ndr.env`。辅助脚本不修改既有外部 URL，不打印 URL 原值（无效 URL 错误也可能包含凭据，只显示固定原因）。

## 2. 原生安装：自动准备 PostgreSQL 16 + TimescaleDB

原生 `install.sh install` 与 `upgrade` 在 `init_env_file` 之后、`provision_database_native` / SQLite 搬迁之前调用 `prepare_postgres_packages`。`--mode docker` 不走本机安装；`--skip-deps` 只跳系统 Python/构建依赖，**不会跳数据库自动准备**。全新安装失败会移除本次未启用 release；升级失败进入既有自动回滚。

### 2.1 何时准备、何时尊重已有连接

辅助脚本只读 env 文件的 `NDR_DATABASE_URL`，按下表决策：

| env 状态 | 行为 |
|---|---|
| 未配置或普通空值 | 本机准备 PG16+Timescale；随后 `postgres_setup.py` 经本机 postgres peer 创建角色/数据库、生成强口令并写回 600 env（不打印） |
| `postgresql+psycopg://…@127.0.0.1/localhost/[::1]:5432/…` | 本机 URL；检测并补齐本机软件/预加载，既有 URL 与口令不轮换 |
| 非 loopback 主机、其它端口（包括 loopback 非 5432） | 视为外部管理端点：**在任何命令前跳过**安装/预加载，不改连接串与口令；DBA 须保证数据库可用，安装器继续校验 |
| 旧 `sqlite://` URL | 识别为升级源，随后原生升级显式向 `postgres_setup.py` 传 `--migrate-legacy-url` 才允许替换；该 flag 只用于安装器已识别的 sqlite URL |
| 其它 scheme/畸形 URL | 不覆盖、不泄露原值，固定错误并退出 |

`--skip-postgres-install` 是显式退出本机自动安装/配置的开关；非 root 在调用任何包命令前固定报错。已有外部 URL 无需该开关也会跳过。跳过后 `postgres_setup.py` 仍校验并需要可达数据库；它不是“自动创建外部数据库”开关。

### 2.2 在线发行版与官方仓库

| 发行版家族 | 使用的官方源 / 安装物 |
|---|---|
| Debian / Ubuntu（ID `debian`、`ubuntu`） | PGDG APT `https://apt.postgresql.org/pub/repos/apt` 的 `<codename>-pgdg main`；TimescaleDB `https://packagecloud.io/timescale/timescaledb/{debian\|ubuntu}/<codename> main`；包 `postgresql-16`、`postgresql-client-16`、`timescaledb-2-postgresql-16` |
| openEuler（`ID=openeuler`） | **显式按 EL9 x86_64（v2.0.1 起仅支持 x86_64，不再支持 aarch64）** 下载 `https://download.postgresql.org/pub/repos/yum/reporpms/EL-9-x86_64/pgdg-redhat-repo-latest.noarch.rpm`；TimescaleDB baseurl `https://packagecloud.io/timescale/timescaledb/el/9/$basearch`。不依赖 openEuler 的 `$releasever`，不是猜成原生 openEuler 仓库 |
| RHEL/CentOS/Rocky/AlmaLinux/Oracle Linux（`rhel`/`centos`/`rocky`/`almalinux`/`ol`） | 按 `VERSION_ID` 主版本仅 EL8/EL9 明示官方 PGDG RPM/Timescale `el/<8\|9>/$basearch`；RPM 包 `postgresql16-server`、`postgresql16`、`postgresql16-contrib` 及匹配主版本的 `timescaledb-2-postgresql-<major>` |

- APT：先确保 `ca-certificates/curl/gnupg/lsb-release`，用 HTTPS 下载 PGDG、Timescale 公钥；`gpg --show-keys --with-colons` 取首条 `pub` 后的指纹，与固定值逐个字符比对后 dearmor 写入 root 的 `/etc/apt/keyrings/sulan-{pgdg,timescale}.gpg`；源条目写 `signed-by=`，不写 `trusted=yes`、`--allow-unauthenticated` 或跳过签名。
- RPM：用 HTTPS 下载并本地安装 PGDG repo RPM；下载 Timescale 公钥、核验指纹后 `rpm --import`，并写 `gpgcheck=1`、`repo_gpgcheck=1`、本地 `gpgkey=file://…`、`sslverify=1`，不写 `--nogpgcheck`；随后 `dnf makecache`。缺少指定命令或发行版/架构不支持时，在安装前失败。
- **openEuler 兼容性没有真机证明**。EL9 RPM 的共享库/依赖在 openEuler 24.03 LTS-SP4 上可能不满足；脚本会真实尝试并保留包管理器日志尾部，失败时输出固定 `POSTGRES_INSTALL_FAILED`、退出码和可操作兜底（§2.4），不会把失败降级为成功，也不擅自混用不兼容系统包。

### 2.3 已预装检测、只补缺、服务与预加载

- 只读发现 root 下常见 `usr/lib/postgresql/<major>/bin`（Debian）与 `usr/pgsql-<major>/bin`（PGDG RPM），并识别 PATH 的 psql（实际服务端需有配套 postgres）。读取实际 `postgres --version` 主版本：支持 PostgreSQL 16 与更高版本；低于 16 明确失败，不降级、不覆盖。
- 已有完整环境：不调用包管理器安装/重建数据库，不 `initdb`；只确保服务运行及预加载。已预装但缺扩展包：仅安装与之主版本匹配的 `timescaledb-2-postgresql-<major>`，不安装/替换 pgsql 服务器。只有**本次新安装**且预装检测不存在时才会初始化空集群（RPM 的 PGDG `postgresql-<major>-setup initdb` 或 `initdb`，仅用于本次新建数据目录）；预装但未初始化的实例不代跑 initdb。
- 通过 `systemctl enable/start` 后仅在等待窗口内轮询 `pg_isready`；成功还需以 postgres peer 用 `psql` 查询：`SHOW server_version_num` 必须 ≥160000，真实 `SHOW config_file` 必须存在。主机有旧集群或多个实例时只核对默认 peer 通道实际服务的版本，不擅自迁移/重建任何集群；端口/peer 不匹配要求管理员改用独立实例或外部 URL。
- `SHOW shared_preload_libraries` 缺 `timescaledb`：先备份真实配置文件为 `postgresql.conf.sulan-backup-<UTC>`（已有文件不覆盖即可改名备份），保留原项去重后用 `ALTER SYSTEM SET shared_preload_libraries = …` 写入自动配置，再 `systemctl restart` 等待就绪；再次查询确认包含 `timescaledb`，否则失败并指向服务日志。仅本次安装了包或改了预加载才重启，既有完整配置且已加载时不重启、不改配置。
- 自动安装的扩展/服务当前面向主版本 16 新装；对预装更高版本使用匹配包名并校验实际版本，但不声称更高版本全链路已实测。包安装成功也不等于扩展已加载或已建 hypertable。

### 2.4 离线包、失败日志与兜底

`--offline` 用于发布包（`--bundle` 隐含离线）与禁用联网；`--pg-offline-dir DIR` 提供本机数据库包目录：

1. 已预装且包完整、只需启用时无需目录。缺软件时才读取目录；离线不会调用 apt/dnf 仓库、curl 或 gpg 导入源，也未提供未签名仓库绕过。
2. DEB 目录仅接受普通（非符号链接）`*.deb`；`dpkg -i` 一次安装目录内的全部包；RPM 只接受普通 `*.rpm`，用 `dnf install -y --disablerepo=* <本地路径…>`。目录需包含所需服务端、客户端和扩展的全部依赖，脚本不会联网补缺；`dnf download --resolve` 或同发行版/架构联网机用 `apt-get --download-only` 收集完整 .deb 后拷贝。不要混用其它发行版/架构或来源不明的包。
3. 缺目录、空目录或缺必需包名时在安装前失败，日志给本地目录准备提示。离线只证明安装器不访问数据库包源；不替代管理员对 RPM/DEB 来源与签名的核验。

**失败时可选路径**（脚本不会自动切换）：

- **本地 RPM/DEB**：使用同一发行版/架构、完整依赖的目录和 `--pg-offline-dir` 重试；适用于受限网络。
- **Docker**：`install.sh --mode docker` 使用内置的 `timescale/timescaledb:latest-pg16` 仓库镜像（由 Docker 守护进程拉取/加载）；不运行本机 `postgres_install.py`。仍需真实 Docker/Compose 与镜像可用，本轮未实测。
- **管理员预装**：安装 PostgreSQL 16+ 与匹配 TimescaleDB，配置 `shared_preload_libraries=timescaledb` 并启动；可用外部 URL，或让自动准备只检测（本机 URL/空 URL 仍会校验/启用服务），也可 `--skip-postgres-install` 完全交管理员准备。若仍需辅助脚本建库，库/Timescale 必须已可用。
- 所有失败尾部保留包管理器/psql/systemctl 的安全日志并固定报错，不伪造成功；凭据不会因日志脱敏失败写入命令行。

## 3. Docker Compose 模式

- bridge（默认）与 host 两个 compose 文件均含 `ndr-db`，镜像 `${NDR_TIMESCALE_IMAGE:-timescale/timescaledb:latest-pg16}`，命名卷 `tsdb_data`；中心 `depends_on: service_healthy`，数据库健康检查 `pg_isready`。
- `install.sh --mode docker` 在 `ndr.env` 生成/保留 `NDR_DB_PASSWORD` 与数字 `NDR_DB_PORT`（默认 5432）；中心连接串/`NDR_TSDB_ENABLED=1` 由 compose env-file 注入，不打印口令。手工 compose 必须提供 `NDR_DB_PASSWORD`。
- bridge：宿主仅发布 `127.0.0.1:${NDR_DB_PORT:-5432}:5432`，中心走内部 DNS `ndr-db:5432`，不绕宿主端口。host：数据库命令显式 `listen_addresses=127.0.0.1`，中心走 `127.0.0.1:${NDR_DB_PORT:-5432}`；宿主仍需用防火墙限制不可信来源访问 9443/5514/5432。
- `latest-pg16` 是浮动标签；生产应固定已验证镜像摘要/内部镜像源并设 `NDR_TIMESCALE_IMAGE`。未启动真实 Docker/TimescaleDB 验证镜像健康或拉起。仅全新 Docker 安装纳入自动建库；旧 Docker 只有 SQLite 时不自动迁移容器内数据，保留备份后按 §4 手工导入可达 PG 再切 compose。

## 4. SQLite → PostgreSQL 数据搬迁

工具 `deploy/migrate_sqlite_to_pg.py`：只读打开 SQLite，用应用当前 ORM 元数据在目标 PG 建表，单事务逐表复制/类型转换/去重/逐表行数核验/恢复活动 ORM 外键并确认 validated；任一步失败回滚，不提交半套数据。保留 SQLite 文件及 WAL/SHM/Journal 只读副本。

原生升级自动流程：旧版本/pre-upgrade 安全备份 → `init_env_file upgrade` 保留已有 PG URL/准备新库 → 准备 PG 软件（§2）→ provision → 若 `DATA_DIR/ndr.db` 存在则搬迁并传 `--require-timescale`。**成功后**原 `ndr.db` 改名 `ndr.db.pre_pg_<UTC>`，WAL/SHM/Journal 改 `.pre_pg` 材料，再运行新版本应用迁移。搬迁失败旧 SQLite URL/文件不动并走旧版回滚。首次从 SQLite 升级的旧备份是 SQLite 归档；新版数据表中最终回滚的写入不应视为业务数据。

```bash
# 维护窗口、停止中心写流量、使用只读副本；密码不要放入命令行。
python3 -B deploy/migrate_sqlite_to_pg.py --sqlite /var/lib/sulan-ndr/ndr.db.pre_pg_COPY \
  --env-file /opt/sulan-ndr/ndr.env --require-timescale --progress-every 10 --json
# 仅普通 PostgreSQL 搬迁预演（显式降级、不算生产时序启用）：
python3 -B deploy/migrate_sqlite_to_pg.py --sqlite COPY --env-file ENV --no-timescale
# 事务内验证后回滚：
python3 -B deploy/migrate_sqlite_to_pg.py --sqlite COPY --env-file ENV --dry-run --no-timescale --json
```

- 严格 `--require-timescale` 查目标 `pg_extension`；缺失则回滚并非零退出，不替 DBA 安装扩展。`--no-timescale` 只用于普通 PG 预演；`auto` 缺失扩展会搬迁并报 `unavailable_pg_only`，不应当作生产成功。
- `--schema` 可迁至指定 schema；自动升级用 public。目标已有额外行时核验失败，不把 skip 当成功；重复主键/唯一键报 skipped。
- 搬迁成功不代替应用层建 hypertable/约束改造；实际目标表以运行时应用迁移为准。
- **旧库类型漂移按目标 ORM 列转换**：`alerts.rule_id` 新目标为 `String(64)`，旧 SQLite `INTEGER` 亲和性读出的整数须转成精确十进制字符串（例如 `9007199254740993` 不得经浮点舍入），探针不透明字符串与 `NULL` 原样保留；`broadcasts.duration_seconds` 新目标为浮点，旧整数秒转 `float`（如 `30→30.0`），已有 `7.5` 原样保留；两个 `ref_id` 的字符串与 `NULL` 原样保留。文本/字节目标也会 UTF-8 解码 SQLite 文本字节；不支持的值类型（如字符串 `rule_id` 的布尔值或浮点）报该表/行/列转换失败并回滚整次事务，不静默截断或猜测。

## 5. ndr.env 关键变量

| 变量 | 用途 |
|---|---|
| `NDR_DATABASE_URL` | 唯一权威连接串。口令含特殊字符必须 URL 百分号编码；通过 env 文件/环境注入，不放命令行。 |
| `NDR_TSDB_ENABLED` | 安装器写 1 请求启用 Timescale；缺扩展的生产配置不算正式启用。 |
| `NDR_DB_PASSWORD` / `NDR_DB_PORT` / `NDR_TIMESCALE_IMAGE` | Docker Compose 插值：口令、宿主 loopback 端口、镜像；原生安装不用这些作为数据库 URL。 |
| `NDR_PG_BIN_DIR` | 可选 PostgreSQL 客户端 bin 目录，备份/恢复搜索 PATH 与常见路径；也接受 `--pg-bin-dir`。 |

## 6. 备份（PostgreSQL 自定义归档）

`ndrctl backup` / `install.sh backup` 调 `deploy/backup.py`。配置 PG 时执行 `pg_dump --format=custom --no-owner --no-acl --lock-wait-timeout=30000 --file <temp>`；密码仅进入 `PGPASSWORD` 子进程环境。`--lock-wait-timeout` 防无限等锁，CLI 有界超时（`--pg-timeout`，默认 3600 秒）。打包前 `pg_restore --list` 校验目录非空；失败不生成“成功”归档。归档 `backup/postgresql.dump` + `data/`（默认不含 PCAP、可 include）+ `certs/` + `manifest.json`；清单含 `database_engine=postgresql`、`backup_method=pg_dump_custom`、`postgres_dump=true`、dump 字节/版本/校验信息。它是逻辑快照，不含服务器角色/表空间等物理对象；恢复需匹配扩展与应用角色已准备。归档含敏感数据/证书。

历史无 PG 配置的备份仍可创建 SQLite 快照，是升级前回滚材料，不是新运行时主存储。

## 7. 恢复与回滚

`deploy/restore_postgres.py --archive BACKUP.tar.gz --env-file ndr.env`（排障可指定临时 `--database-url`，不推荐）只读取归档固定 regular 成员 `backup/postgresql.dump`，校验后执行：

`pg_restore --clean --if-exists --no-owner --no-acl --exit-on-error --single-transaction --dbname <专用目标库> <dump>`

- **整库清理覆盖式恢复**：修改/删除同名对象，只指向专用 NDR 数据库，不指向共享实例其它业务库；不覆盖 env。恢复前停写流量并先安全备份。
- `install.sh restore`：确认安装、停服务、解包校验、恢复前安全备份，再恢复 PG 与 data/certs；PG 恢复失败尝试安全备份重建、退回旧目录并重启旧服务若失败同样回滚；健康/版本验证失败回滚。若安全备份本身无法恢复，日志要求人工用备份处置，不声称所有故障能自动成功。
- 原生升级回滚恢复升级前 env/状态；含 PG dump 时自动 pg_restore（Docker 也走 `restore_pg_from_backup`）。首次 SQLite→PG 的旧版回滚材料为 SQLite 备份，不是 PG dump。旧 SQLite 归档在新运行时只读保存，不把解出 `data/ndr.db` 当 PG 恢复；取回旧业务需维护窗口用旧程序/支持旧 schema 的迁移器。
- 需要本机匹配 pg_dump/pg_restore（或 `--pg-bin-dir`/`NDR_PG_BIN_DIR`）。本次真实验证是 PG16.2；跨主版本、部分归档（缺数据库成员）、Timescale 扩展完整清理恢复语义未验证。

## 8. 故障排查

| 现象 | 检查与处置 |
|---|---|
| openEuler 自动安装失败/退出码 1 | 读 `POSTGRES_INSTALL_FAILED` 上方包管理器输出尾部；确认 x86_64（仅 x86_64 受支持）与 EL9 官方源网络/DNS/签名/依赖。不要重复猜仓库或手动伪造成功；改用完整本地 RPM 目录 `--pg-offline-dir`、`--mode docker` 或预装后 `--skip-postgres-install`。 |
| `缺少命令 …` / GPG 指纹不匹配 / 无 .deb/.rpm | 补齐系统工具/网络或校验官方公钥；拒绝启用软件源是安全边界，不用跳过验签。离线确认目录存在、包名齐全且包含全部依赖。 |
| 已有 PostgreSQL 15 或非16数据目录 | 不降级/不覆盖；安装独立 PG16 实例/外部兼容库或升级由 DBA 规划，必要时显式跳过辅助安装。 |
| 只检测到部分二进制/无法定位 config_file | 检查包管理器与服务状态；确认 postgres peer 通道实际服务的版本 ≥16、`SHOW config_file` 可读；多集群用独立实例/外部 URL，不强行迁移。 |
| `pg_isready` 超时/预加载启动仍失败 | `systemctl status <unit>`、数据库 journal、配置备份是否可读；查看校验后 `SHOW shared_preload_libraries`。脚本不会假报已启用。 |
| `CREATE EXTENSION timescaledb` 失败 | 安装匹配主版本扩展，设置预加载并重启；应用角色无超级用户时由 DBA 建扩展。部署不绕过权限。 |
| 初始化报要求 PostgreSQL/拒绝 SQLite；外部 URL 却仍找本机数据库 | 查 env 的 `NDR_DATABASE_URL`/`NDR_TSDB_ENABLED` 与 compose 插值。脚本只把 loopback:5432 视为本机候选；外部 URL 不自动建库，需 DBA 预建，不能只切连接串就称迁移成功。 |
| 迁移报缺 timescaledb / 严格模式非零退出 | 生产修复扩展/预加载；预演显式 `--no-timescale` 并标注降级。核对报告无半套提交、回滚后旧 SQLite URL/文件保留。 |
| pg_dump/restore 找不到或不匹配 | 安装匹配客户端，设 `NDR_PG_BIN_DIR`/`--pg-bin-dir`，看脱敏后的错误。 |
| 升级/恢复自动回滚仍不健康 | 停业务写流量、保留 backups 安全备份，查 `journalctl -u sulan-ndr` 与 PG 日志；不要覆盖唯一备份。 |

## 9. 已执行验证与未验证边界

**历史真实 PostgreSQL 16.2（无 TimescaleDB 扩展）证据**：本地专用测试库 `sulan_ndr_deploy_test`，从未连生产/他人数据库；SQLite→PG 搬迁 auto 62 表/68 行/0 跳过并报告 `unavailable_pg_only`；严格 `--require-timescale` 退出1且目标 schema 0 表回滚；真实 pg_dump 备份、独立测试库 pg_restore 恢复两次成功并核对表/行；`restore_postgres.py` 成功。两架构 wheelhouse 校验均 PASS（各39 wheel，psycopg-binary 的 aarch64 标签需要 glibc≥2.28；x86_64/aarch64 仅 `pip --dry-run --no-index` 解析，不是真实 Linux 安装）。

**t38 自动安装验证（2026-12-18）**：`tests/test_postgres_install.py` 22 项通过，加既有备份/部署测试共65项本地通过（详见最终交付记录）；`bash -n src/install.sh`、两份 compose 解析通过。状态机假命令验证：Debian/Ubuntu、openEuler 24.03、Rocky 9/8 的源 URL/包名/指纹拦截/安装命令；openEuler 包安装与 makecache 失败时保留依赖日志并给离线/docker/预装跳过提示，不执行 initdb/systemctl；离线本地 DEB/RPM 不联网；预装完整只启动、不重装/不 initdb/不改无预加载配置；预装缺扩展只补扩展；预装 PG17 完整环境被复用，不降级；非 root 零命令；无效 URL 不回显；预装完整且已预加载不重启。

**t31 列类型对齐补验（2026-12-18）**：本地真实 PostgreSQL 16.2（无 TimescaleDB 扩展、专用临时 schema，未连接生产库）用旧 `INTEGER` 规则 ID/秒数的隔离 SQLite 样本实迁：`alerts` 3 行、`broadcasts` 3 行全部入库；PG 中 `rule_id` 实为 `character varying`，`9007199254740993` 无舍入、探针值 `probe-α-2026` 与 `NULL` 保留；`duration_seconds` 实为 `double precision`，整数 `30` 变 `30.0`、`7.5` 保留；`ref_id` 字符串与空值保留。同一样本再迁为 inserted=0/skipped=6，幂等。单元测试 `test_migration_converters_follow_t31_alert_and_broadcast_type_changes` 覆盖转换、布尔/小数误存规则拒绝及两项 `ref_id` 列。该补验只针对三个类型变化，不代表其它旧库数据漂移或完整升级回滚已实测。

**未在真实 Linux/openEuler 执行**：apt/dnf 实际下载/签名/包依赖解析、systemd 新装/服务状态、runuser peer SQL、真实首次/升级自动安装、真实 SQLite→PG 切换与自动回滚整机流程。假命令测试不能证明 openEuler 24.03 LTS-SP4 上 EL9 PGDG/TimescaleDB RPM 依赖能满足；必须由实体机验收。未启动真实 Docker/TimescaleDB 扩展/hypertable/压缩/保留策略端到端；未验证 aarch64 或 glibc2.17 安装新 psycopg wheel。

**发布构建注意**：发布包 `deploy/` 必须携带 `postgres_install.py`、`postgres_setup.py`、`migrate_sqlite_to_pg.py`、`restore_postgres.py`；`install.sh` 缺 `postgres_install.py` 会明确拒绝旧发布包。发布构建范围已将四个 helper 列入 `src/scripts/build-release.sh` 的白名单及可执行权限（本轮未重建正式发布包）。验收打包产物时仍须实际核对这些文件存在，再声称自动安装能力已随包交付。
