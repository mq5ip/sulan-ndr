# deploy/ —— 部署工程资源

本目录是「溯澜 NDR」Linux/openEuler 部署资产，**唯一用户入口是仓库根的 `install.sh`**（安装完成后也可用 `ndrctl`）。

| 路径 | 说明 |
|---|---|
| `../install.sh` | 一键部署入口：install / upgrade / uninstall / status / restart / backup / restore / doctor |
| `lib/common.sh` | 安装脚本公共函数库（日志、环境文件、JSON、健康检查、前端版本注入等） |
| `backup.py` | 备份/校验工具：新运行时用 `pg_dump --format=custom` 输出 `backup/postgresql.dump`（加 data/、certs/ 与清单）；未配置 PG 的历史 SQLite 实例仍可热备作回滚材料 |
| `postgres_install.py` | 原生安装/升级自动准备 PostgreSQL 16+TimescaleDB：官方签名源、只补缺失软件、预装版本复检/不降级、本地报包离线、预加载合并与服务校验；非 root/外部 URL 边界及失败兜底见部署指南 |
| `postgres_setup.py` | 经本机 postgres peer 建专用角色/数据库与扩展；不在 argv/日志泄露口令，不改写外部 URL；升级显式迁移旧 SQLite URL 时才生成新连接 |
| `migrate_sqlite_to_pg.py` | SQLite 只读复制到 PostgreSQL：应用元数据建表、事务内搬数核验、严格 TimescaleDB 检查可回滚 |
| `restore_postgres.py` | 从备份归档的 `backup/postgresql.dump` 对专用目标库执行事务性覆盖恢复（`--clean --if-exists`，风险见指南） |
| `migrate.py` | 数据库兼容迁移（自动补建缺失表、为已有表补缺失列，事务内完成） |
| `healthcheck.py` | 健康检查（HTTPS /api/v1/health + 版本校验），用于 Docker HEALTHCHECK 与 doctor |
| `systemd/sulan-ndr.service.in` | systemd 单元模板（安装时替换路径/端口/用户后写入 /etc/systemd/system） |
| `Dockerfile` | 运行镜像构建（Python 3.11；支持在线 pip 与离线 wheelhouse，仅支持 x86_64/amd64） |
| `docker-compose.yml` | bridge 模式 compose（`ndr-center`：9443 与 5514/udp+tcp，data 与 certs 卷） |
| `docker-compose.host.yml` | host 网络模式 compose（可选；NET_RAW/NET_ADMIN，直接监听主机端口，适合旁路实时采集） |
| `docker-entrypoint.sh` | 容器入口（确保数据目录；证书缺失时尝试生成自签证书） |
| `certs/` | TLS 证书目录（运行时生成，不提交；见 `certs/README.md`） |
| `wheelhouse/x86_64/` | Linux manylinux x86_64 离线 Python wheel（CPython 3.11；含 MANIFEST/SHA256SUMS 与校验脚本；v2.0.1 起移除 aarch64） |
| `tests/verify_deploy.sh` | 部署脚本隔离模拟验证（Windows/MSYS 与 Linux 均可运行；不连接真实 systemd/docker） |

完整部署说明（仅 x86_64、双模式、离线包、升级回滚、备份恢复、卸载、验证记录与未验证边界）见
[`docs/POSTGRESQL_DEPLOYMENT.md`](../docs/POSTGRESQL_DEPLOYMENT.md) 与 [`docs/DEPLOYMENT.md`](../docs/DEPLOYMENT.md)。

离线包与 wheelhouse 构建脚本位于仓库 `scripts/`：

- `scripts/build-release.sh`：生成 `sulan-ndr-<版本>-linux-x86_64.zip`、`sulan-ndr-<版本>-offline-all.zip`、`sulan-probe-<版本>-linux-x86_64.zip`（附 SHA256SUMS）；`--docker` 可额外构建并导出 x86_64 镜像 tar。
- `scripts/build-wheelhouse.sh`：下载 Linux manylinux x86_64 wheel 并校验（`--arch all|x86_64`）。

> 边界说明：当前仓库在 Windows 开发机上完成脚本编写与隔离模拟验证，**尚未在真实 openEuler 24.03 LTS 主机或真实 Docker 守护进程上实测**；首次部署请按 `docs/DEPLOYMENT.md` 的「实机验收步骤」执行并关注 `ndrctl doctor`。
