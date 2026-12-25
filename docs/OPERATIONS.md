# 溯澜 NDR 运维手册（OPERATIONS）

> **PostgreSQL/TimescaleDB 改造优先提示（2026-12-18）**：原生安装/升级会尝试准备 PostgreSQL 16 + TimescaleDB（官方源、预装复检、本地离线包和显式跳过/兜底）；备份/恢复为 PostgreSQL 自定义归档。下文旧 SQLite 热备、默认 SQLite 路径及历史验收数字仅作历史记录。请先读 [POSTGRESQL_DEPLOYMENT.md](POSTGRESQL_DEPLOYMENT.md)，其中区分真实 PG16.2 备份/搬迁证据与仅在假命令测试的 Linux 自动安装（openEuler 包依赖真机未验证）。

> 适用版本：v2.0.1 ｜ 适用部署：openEuler 24.03 LTS（仅 x86_64；v2.0.1 起不支持 aarch64，原生 systemd 默认或 Docker 可选）以及 Windows 本地演示模式。
> 部署步骤与脚本参数以 [docs/DEPLOYMENT.md](DEPLOYMENT.md) 和仓库根 [README.md](../README.md) 为准；本文聚焦上线后的日常运维、变更、排障与安全边界。
> **验证边界（T72 最新，2026-12-16）**：本地隔离模拟验证在 Windows 开发机 + Git Bash + mockbin 完成；**T72 最终**：对最终 `releases/sulan-ndr-1.0.0-offline-all.zip`（构建 `1.0.0.20261216033959.nogit`）运行 `verify_deploy.sh` **19 段（1–18 节 + 2b 生产模式安全节）PASS=680 / FAIL=0**（退出码 0；第 18 节 helper 自测 115 项 + 安装/卸载/旧包兼容 + 18.1 UMask=0022 + 18.5 umask 077 权限回归；后端队列 API 由 T74 提供，见 §5.5 与 `docs/modules/system.md` §18.7）；探针安装器 `verify_probe_install.sh` **PASS=150 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（各 36 wheel）；发布扫描 10 标签 0 违规；后端全量 pytest **1023 passed / 31 deselected（重复 wrapper 去重，非 skip）/ 0 failed/error**；前端 `tsc` 0 / Vitest **63 文件 497 用例** / build 成功；冒烟 **88/88**（32.8s）。**真实主机验收**：新正式主机 `203.0.113.10`（`198.51.100.20`，openEuler 24.03 LTS-SP4 x86_64）完成部署升级、控制台系统内离线升级、ET Open 真实公网特征库升级/回滚与 38 项 Playwright E2E；旧实验主机 `192.0.2.138` 已取消，仅保留历史记录。详细门禁、实机证据与未验证边界见 `docs/DEPLOYMENT_VERIFICATION.md` T72 节与 `docs/QA_REPORT.md` §17。

## 1. 运行形态与关键路径

| 形态 | 入口 | 服务/进程 | 数据目录 |
|---|---|---|---|
| 原生 systemd（生产默认） | `https://<主机>:9443/` | `sulan-ndr.service`（用户 `ndr`，`User=ndr`） | 默认 `/opt/sulan-ndr/data` |
| Docker（可选） | `https://<主机>:9443/` | compose 项目 `sulan-ndr`，容器 `sulan-ndr-center`（host 网络模式名称见 compose） | 挂载到容器 `/app/data` |
| Windows 本地演示 | `http://127.0.0.1:8000/` | `scripts/start-windows.bat` 启动的 uvicorn 进程（PID 写入 `data/ndr.pid`） | `data/`（源码仓库为 `src/data/`，不随发布包分发） |

安装后的默认目录布局（`--install-dir` 可改）：

```text
/opt/sulan-ndr/
  releases/<版本>-<时间戳>/   版本化发布目录（backend/、backend/probe/、frontend/dist/、.venv/、deploy/）
  current -> releases/...     当前运行版本；回滚只需切回旧发布目录
  data/                       持久数据：ndr.db、.secret、pcap/、files/、logs/、reports/、exports/、signatures/、upgrade/、geoip/、uploads/
  deploy/certs/               TLS 证书 server.crt / server.key（不随升级/默认卸载删除）
  backups/                    backup_ / pre_upgrade_ / pre_restore_ 备份归档
  ndr.env                     运行环境（权限 600；含 NDR_INITIAL_ADMIN_PASSWORD、TLS 路径、端口、构建号等；改密后该初始口令值不会自动清除，请手动替换为占位）
  install.json                安装清单（版本/构建/架构/模式/路径/端口/时间）
```

`/usr/local/bin/ndrctl` 是安装脚本生成的运维包装命令，等价于 `bash <安装目录>/current/install.sh <子命令>`（具体以生成脚本为准）。

## 2. 日常服务管理

### 2.1 原生 systemd

```bash
sudo systemctl status sulan-ndr --no-pager
sudo systemctl restart sulan-ndr
sudo journalctl -u sulan-ndr -f
ndrctl status
ndrctl doctor
ndrctl restart
curl -k https://127.0.0.1:9443/api/v1/health
curl -k https://127.0.0.1:9443/api/v1/version
```

- systemd 单元为 `/etc/systemd/system/sulan-ndr.service`，关键项：`User=ndr`、`Group=ndr`、`Restart=on-failure`、`TimeoutStopSec=30`、`LimitNOFILE=65535`、`AmbientCapabilities=CAP_NET_RAW`、`NoNewPrivileges=true`、`PrivateTmp=true`，uvicorn 通过 `--proxy-headers --forwarded-allow-ips 127.0.0.1` 只信任本机代理头。
- 修改 `ndr.env` 后必须 `ndrctl restart` 或 `systemctl restart sulan-ndr` 才生效。
- 健康检查：`GET /api/v1/health`（数据库异常时返回 503；其他组件降级时 `status=degraded` 但 HTTP 200）；`GET /api/v1/ready`；版本 `GET /api/v1/version`。

### 2.2 Docker 模式

```bash
docker compose -p sulan-ndr --env-file /opt/sulan-ndr/ndr.env -f /opt/sulan-ndr/current/deploy/docker-compose.yml ps
docker logs -f sulan-ndr-center
ndrctl status
ndrctl restart
ndrctl doctor
```

- `NDR_DOCKER_NETWORK=host`（写入 `ndr.env`）时使用 `deploy/docker-compose.host.yml`，容器为 host 网络并授予 `NET_RAW`/`NET_ADMIN`，直接占用主机 9443 与 5514；仅在需要旁路实时采集时启用。
- bridge 模式映射 `NDR_HTTPS_PORT:9443` 与 `NDR_SYSLOG_PORT:5514`（udp/tcp）。
- 容器默认以 root 运行（`SECURITY_REPORT.md` §5.3 已记录原因与缓解：`no-new-privileges`、host 模式 `cap_drop`）。生产优先原生 systemd（`User=ndr`）。
- `ndrctl` 通过 `docker compose -p sulan-ndr --env-file <install>/ndr.env` 管理容器；停止/启动/升级沿用同一 compose 项目名。

### 2.3 页面与 API 入口

- 控制台与四块态势大屏：`https://<主机>:9443/`（`/screen/overview`、`/screen/topology`、`/screen/geo`、`/screen/attack-chain`）。
- REST API：`https://<主机>:9443/api/v1/...`；WebSocket：`/api/v1/ws`（必须先 `POST /api/v1/auth/ws-ticket` 获取 30 秒一次性票据再连接 `?ticket=...`；旧 `?token=` 已禁用）。
- 生产环境（`NDR_ENV=production` 且非 demo）默认关闭 Swagger/OpenAPI 文档（`/docs`、`/redoc`、`/api/v1/openapi.json` 不可用）；需要排障时仅在测试/开发环境启用。
- 响应头包含 CSP、`X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy`，HTTPS 或受信代理 `X-Forwarded-Proto: https` 时带 HSTS。

## 3. 配置与数据

### 3.1 `ndr.env` 主要键

| 键 | 说明 |
|---|---|
| `NDR_ENV` | `production` |
| `NDR_DEMO_MODE`、`NDR_SEED_DEMO` | 生产默认 `false`（不注入演示数据）；Windows 演示脚本设为 `true` |
| `NDR_DATA_DIR` | 数据目录（默认 `<install>/data`，仅首次 install 可设置） |
| `NDR_TLS_CERT`、`NDR_TLS_KEY`、`NDR_CERTS_DIR` | 证书/私钥与证书目录 |
| `NDR_HTTPS_PORT`、`NDR_HTTP_HOST` | 对外 HTTPS 端口（默认 9443）；内部 HTTP 默认仅 `127.0.0.1` |
| `NDR_LOG_LEVEL` | 默认 `INFO`；排障可临时调 `DEBUG` |
| `NDR_BUILD`、`NDR_GIT_COMMIT`、`NDR_ARCH`、`NDR_OFFLINE` | 构建与安装元信息（`/api/v1/version`、前端 `index.html` meta、`install.json` 一致性依据） |
| `NDR_INITIAL_ADMIN_PASSWORD` | 安装脚本生成的初始口令（`ndr.env` 权限 600；首次改密后产品仅删除 `<data_dir>/initial_admin_password.txt`，**不会**自动清除本项；请在确认新口令可用后手动删除 `ndr.env` 中该行）。**T59 起升级保留**：`install.sh upgrade` 不会重新生成/回写已删除的该键，已有值原样保留不覆盖，也不会重置已有管理员口令；若首登未改密且该键缺失，升级只告警保留现状、不生成新口令。`ndrctl doctor` E-04 仅在“管理员已改密且键仍存在”时告警。 |
| `NDR_CAPTURE_INTERFACE` | 采集网卡；留空时自动选择第二块物理网口（排除管理口/回环/虚拟网卡） |
| `NDR_CAPTURE_AUTO_CREATE` | 默认可自动创建默认实时采集任务；设为 `0`/`false`/`no`/`off` 可禁用（见 §8.1） |
| `NDR_RESPONSE_LIVE_ENABLED` | 防火墙真实联动总开关，默认 `false` |
| `NDR_HOST_OPS_ENABLED` | 主机运维（网卡/路由/DNS/systemd/重启/隔离）开关，默认 `false` |
| `NDR_TRUSTED_PROXIES` | 可信反向代理地址列表（默认 `127.0.0.1,::1`）；只有直连对端命中时才解析 `X-Forwarded-For` |
| `NDR_INITIAL_ADMIN_PASSWORD` 之外的密钥 | `ndr.env` 不保存数据密钥；`<data_dir>/.secret` 自动生成，用于令牌签名与敏感配置加密 |

系统运行期可调参数在控制台「系统设置」/ `GET/PUT /api/v1/system/settings` 中维护（管理员），键清单见 `docs/API.md` §21.2。敏感设置（Provider API Key、设备口令等）不回显明文。

### 3.2 数据目录与保留

`<data_dir>` 关键内容：`ndr.db`（SQLite，WAL 模式，含 `-wal`/`-shm`）、`.secret`（**必须与数据库一同备份**，丢失会导致加密凭据/令牌不可用）、`pcap/`、`files/`（隔离区，危险扩展名落盘改写为 `.qtn`）、`logs/`、`reports/`、`exports/`、`signatures/`、`upgrade/`、`geoip/`、`uploads/`、`initial_admin_password.txt`（仅首次启动未注入环境变量时短暂存在，改密后删除）。

保留策略默认值（系统设置 `retention.*`，后台任务 `storage.retention` 每 6 小时清理）：流 30 天、DNS 30 天、TLS 30 天、日志 30 天、告警 180 天、审计 180 天、还原文件 30 天、未引用 PCAP 7 天；磁盘水位守护 `storage.disk_guard` 每 30 秒检查，达到紧急水位（默认 90%）后按严重度分档缩短有效保留天数并清理孤立 PCAP/最旧未引用 PCAP，直到降到目标水位（默认 80%），引用中的证据文件始终保留；使用率达到临界水位 95% 时进入紧急释放，按最旧优先删除 `source=live` 原始采集 PCAP 并清空对应告警/流外键（告警/事件记录与其他证据保留），同时采集侧在磁盘使用率 ≥ 94% 或可用 < 1024MB 时暂停写新 PCAP（流/告警继续入库）；PCAP 另有容量上限 `retention.pcap_max_mb` 与 85% 预警阈值 `retention.pcap_disk_max_percent`。手动清理入口：控制台「系统设置 → 存储清理」或 `POST /api/v1/system/storage/purge`（需 `storage.purge` 确认令牌；先 `POST /api/v1/system/storage/purge/preview` 预览）。**部署时务必确保根分区足够大**：`/opt/sulan-ndr` 下全部数据与 PostgreSQL 数据目录默认都在根分区 `/`。

## 4. 账号、初始口令与安全运维

### 4.1 初始管理员口令（无固定默认口令）

- 安装脚本 `install.sh` 未指定 `--admin-password` 时自动生成随机强口令，仅写入 `<install>/ndr.env` 的 `NDR_INITIAL_ADMIN_PASSWORD`（文件权限 600），**安装输出不明文回显**。查看：`sudo sed -n 's/^NDR_INITIAL_ADMIN_PASSWORD=//p' /opt/sulan-ndr/ndr.env`（请在受控终端执行，勿粘贴到工单/聊天）。
- 若直接以源码/容器启动且未设置 `NDR_INITIAL_ADMIN_PASSWORD`，后端首次启动生成随机强口令写入 `<data_dir>/initial_admin_password.txt`（POSIX 0600，日志只打印文件路径不打印口令）；首次登录强制改密成功后该文件自动删除。
- 如需自动化/演练可显式设置 `NDR_INITIAL_ADMIN_PASSWORD=<强口令>` 或安装时 `--admin-password`（仅允许字母数字与 `@%+_.-`，8~64 位）。该方式不会跳过首次强制改密。
- **升级保留语义（T59）**：管理员改密并从 `ndr.env` 删除 `NDR_INITIAL_ADMIN_PASSWORD` 后，`install.sh upgrade` 不再回写该键，也不重置管理员口令；已有管理员且键缺失时升级日志提示“升级保留 ... 未写入 ...”；首登未改密且键缺失时仅告警“不生成新口令”，已有凭据保持可用。全新首次安装仍按既有安全规则生成随机强口令写入 `ndr.env`（600，不回显）。
- 用户名固定为 `admin`；首次登录后跳转 `/change-password`，改密前除 `/auth/me`、`/auth/change-password`、`/auth/refresh`、`/auth/logout` 外的接口返回 403 `password_change_required`。**不存在旧版本固定默认口令**。
- Windows 上 `chmod 0600` 不生效（权限受 Windows ACL 控制），部署到 Linux 后请执行 `stat -c '%a %n' /opt/sulan-ndr/ndr.env /opt/sulan-ndr/data/initial_admin_password.txt` 复核。

### 4.2 角色与权限

- `viewer`（只读）< `analyst`（告警/事件处置、回放、响应模拟、AI、日志/资产维护等）< `admin`（用户、系统设置、特征库、设备与策略、确认令牌、卸载级操作）。具体权限矩阵见 `docs/API.md` §21.1。
- 修改/停用/重置用户密码、登出、改密、刷新令牌重放均会吊销相关 refresh/API Token 并使既有 access Token 失效（`token_version`）。
- 登录失败统一返回 401 `invalid_credentials`（不暴露账号是否存在/锁定状态）；失败 5 次锁定 15 分钟（`security.login.*`）；单进程 LRU 限流。
- API Token 形如 `tj_<prefix>_<secret>`，明文仅创建时返回一次；按 scope（如 `alerts:read`、`*`）与角色取交集。`must_change_password` 用户不能用 API Token 绕过改密。敏感操作审计写入 `audit_logs`（控制台「系统 / 审计日志」或 `GET /api/v1/audit-logs`）。
- 高危系统操作（`service.restart`、`host.reboot`、`network.apply`、`dns.apply`、`host.isolate`、`host.restore`）需管理员通过 `POST /api/v1/system/confirmations` 签发 120 秒一次性 `X-Confirm-Token`；非 Linux 或对应开关关闭时走显式模拟（`simulated:true, executed:false`），不消耗令牌。
- **已知限制**：当前版本未提供“唯一管理员忘记密码”的离线 CLI 重置命令。请至少保留两个管理员账号，按最小权限发放；人员离岗立即停用账号。若唯一管理员不可用，按备份/恢复流程回到已知口令的备份点或联系二线维护处理（操作前先备份 `data/` 与 `ndr.env`）。

### 4.3 安全开关默认值（请保持关闭直到完成评审）

`response.live_enabled=false`、`response.require_approval=true`、`host.ops_enabled=false`、`NDR_RESPONSE_LIVE_ENABLED=false`、`NDR_HOST_OPS_ENABLED=false`。防火墙与主机隔离/恢复默认 `simulated`（结果 `executed:false`，绝不伪造成功）；开启 live 需环境变量 + 系统设置 + 设备 `mode=live` + 管理员审批 + 审计，且受保护目标（回环、管理口 IP、`response.protected_targets`）永远拒绝。

## 5. 升级与回滚

### 5.1 升级前检查

1. 记录当前版本：`ndrctl status`、`curl -k https://127.0.0.1:9443/api/v1/version`。
2. 手动备份：`ndrctl backup`（或 `sudo bash /opt/sulan-ndr/current/install.sh backup`），确认 `backups/` 中出现新归档并复制到异地。
3. 校验新包：`sha256sum -c SHA256SUMS`；核对 `RELEASE.json` 的 `version`/`build`。
4. 阅读新版本 `docs/CONTRACT_CHANGES.md` 与数据库迁移说明。

### 5.2 升级命令

```bash
# 原生模式：使用离线 ZIP 升级（推荐；自动校验并安全解压）
sudo bash install.sh upgrade --bundle sulan-ndr-1.0.0-offline-all.zip --yes
# 已安装实例也可通过 ndrctl
ndrctl upgrade --bundle sulan-ndr-1.0.0-offline-all.zip
# 在线/源码升级（使用当前发布源，需网络）
sudo bash install.sh upgrade --yes
```

升级流程：停止服务 → 自动生成 `backups/pre_upgrade_<旧版本>_*.tar.gz` → 新发布目录安装依赖 → `deploy/migrate.py` 兼容迁移（补表/补列，事务内）→ 切换 `current` → 启动并校验 `/api/v1/health` 与 `/api/v1/version`。成功输出 `升级完成：OLD → NEW`。

### 5.3 失败回滚

- 迁移、启动或健康/版本校验任一失败时脚本自动切回旧发布目录并重启旧版本，保留备份位置提示；回滚后仍不健康退出码为 5，需人工排查（`journalctl -u sulan-ndr -n 200`、`ndrctl doctor`）。
- 手工回退：`ls -l /opt/sulan-ndr/releases/` 找到上一发布目录，按脚本提示切换 `current` 并 `ndrctl restart`；如数据库已迁移需用 `pre_upgrade_*` 备份恢复（见下节）。

### 5.4 升级后验证

```bash
ndrctl status && ndrctl doctor
curl -k https://127.0.0.1:9443/api/v1/version
# 浏览器登录，确认登录页/大屏/控制台可用、数据仍在、告警/事件可检索
```

### 5.5 系统内离线升级（管理端，T75 部署侧）

- 能力：管理员在 Web 端上传离线发布 ZIP，由 `sulan-ndr-offline-upgrade.path` 监听 `<install_home>/upgrade/queue`，触发 root oneshot 助手 `deploy/offline_upgrade_helper.py` 校验并调用 `install.sh upgrade --bundle <zip> --yes`，无需人工 SSH。上传/作业/状态/审计 API 由 T74 提供（详见 `docs/modules/system.md` §18、`docs/DEPLOYMENT.md` §7.1）。
- 目录与权限：`<install_home>/upgrade/{jobs,queue,files,status,logs}`（750，`ndr:ndr`）；`upgrade/jobs/<job_id>.json` 描述暂存 ZIP 与 SHA-256，写 `upgrade/queue/<job_id>.trigger` 触发；状态 `upgrade/status/<job_id>.json`（0640），日志 `upgrade/logs/<job_id>.log`（状态/尾部脱敏，尾部最多 50 行/8 KiB）。助手只从自身路径推导安装目录，拒绝非本机/越界路径、符号链接/特殊文件条目、超限（ZIP 512 MiB/解压 1 GiB/20,000 条目）、SHA 不符与非本机架构包，且要求 `RELEASE.json` 合法（product/package_format/license=MPL-2.0/arch）与顶层完整。
- 运维：触发后可在页面/状态文件查看 `status`（`validating/upgrading/restarting/succeeded/rolled_back/failed`）与日志尾部；失败自动回滚由 `install.sh upgrade` 完成（退出码 5 表示回滚未成功，需人工处理）；助手结束后清理 trigger 与暂存 ZIP。旧发布包无助手时安装器告警并跳过该能力；`uninstall` 会停用/删除两个 offline 单元并清理 trigger。
- 故障排查：`systemctl status sulan-ndr-offline-upgrade.path`、`systemctl list-units 'sulan-ndr-offline-upgrade*'`、`journalctl -u sulan-ndr-offline-upgrade.service -n 200`、`ndrctl doctor`。未验边界：真实 systemd `.path` 触发与真实 root 助手实机端到端升级尚未实机验证（当前为 mock+sysroot 与夹具自测 109 条、verify_deploy 第 18 节）。

- **T72 真实主机验证（2026-12-16，203.0.113.10）**：管理员登录控制台 →「系统升级」页上传正式离线包 ZIP 与 SHA-256 → 二次确认弹窗 → 作业 `queued → validating → upgrading → restarting → succeeded`，服务重启期间前端提示并自动恢复轮询；升级后 `/api/v1/version` 为新构建、`install.json` 记录 previous_release_dir 且旧 release 保留、自动备份位于 `/opt/sulan-ndr/backups/pre_upgrade_*`、审计 `system.offline_upgrade.*` 可查、临时上传文件清理、管理员 `admin` 密码摘要不变且 `must_change_password=0`；JSON 作业记录在 `/opt/sulan-ndr/upgrade/jobs/`、队列 `/opt/sulan-ndr/upgrade/queue/` 为空。排查时查看 `journalctl -u sulan-ndr-offline-upgrade`、`/opt/sulan-ndr/upgrade/logs/` 与升级页历史日志（已脱敏）。
## 6. 备份与恢复

```bash
ndrctl backup                                   # 生成 backups/backup_<版本>_<UTC时间>.tar.gz
ndrctl restore --latest --yes                   # 恢复最近一次备份
ndrctl restore /opt/sulan-ndr/backups/backup_1.0.0_20261215T020000Z.tar.gz --yes
```

- 归档内容：`data/`（SQLite 在线热备 + 文件/PCAP/日志等）、`certs/`、`manifest.json`。默认保留最近 10 个手动备份。
- 恢复步骤：校验归档 → 拒绝不安全路径 → 停服务 → 自动创建 `pre_restore_*.tar.gz` 安全备份 → 替换 `data/` 与 `certs/` → 启动并校验健康/版本。失败自动回退并返回非 0（回退后仍不健康返回 5）。
- 建议：每日定时 `ndrctl backup`（cron/systemd timer），备份目录异地同步；恢复演练每季度至少一次；备份含 `.secret`、设备凭据、证书与数据库，按敏感数据保护。
- 仅数据目录备份（手工/容器）：停服或在线复制 `ndr.db`、`-wal`、`-shm` 与 `.secret` 必须一致；优先使用 `ndrctl backup` 的 SQLite 热备，避免直接 `cp ndr.db`。

## 7. 证书、端口与防火墙

### 7.1 TLS 证书

- 安装/升级时若证书缺失自动生成自签证书：`<install>/deploy/certs/server.crt`（CN=sulan-ndr，RSA 2048，825 天）与 `server.key`（权限 600）；已存在则复用，升级与默认卸载不删除。
- 替换为 CA 证书：

```bash
sudo install -m 644 fullchain.pem /opt/sulan-ndr/deploy/certs/server.crt
sudo install -m 600 privkey.pem  /opt/sulan-ndr/deploy/certs/server.key
# 或修改 ndr.env 中 NDR_TLS_CERT / NDR_TLS_KEY 指向实际路径（运行用户 ndr 必须可读）
sudo chown ndr:ndr /opt/sulan-ndr/deploy/certs/server.crt /opt/sulan-ndr/deploy/certs/server.key
sudo chmod 600 /opt/sulan-ndr/deploy/certs/server.key
ndrctl restart && ndrctl doctor
openssl x509 -in /opt/sulan-ndr/deploy/certs/server.crt -noout -subject -dates
```

- Docker 模式将 `<install>/deploy/certs` 挂载到容器 `/app/certs`；替换后 `ndrctl restart`。
- 在使用反向代理（如 `frontend/nginx.conf` 模板）时，必须让后端只信任代理来源：`--forwarded-allow-ips 127.0.0.1` / `NDR_TRUSTED_PROXIES`，并在代理侧设置 `X-Forwarded-For $remote_addr`、`X-Forwarded-Proto https` 与安全头（CSP/HSTS）。

### 7.2 端口与 firewalld

- 默认端口：`9443/tcp`（HTTPS 控制台/API/WS）；`5514/udp` 与 `5514/tcp`（Syslog 日志源，按需开放或映射到 514）。HTTP 8000 仅本机开发。
- `install.sh` 不修改防火墙；需要远端访问时：

```bash
sudo firewall-cmd --permanent --add-port=9443/tcp --add-port=5514/udp --add-port=5514/tcp
sudo firewall-cmd --reload
sudo firewall-cmd --list-ports
```

- 仅本机访问可保持默认拒绝；旁路采集网口无需对外开放端口。管理口与采集口分离时，管理口只放行管理网段。

## 8. 日志、健康与监控

- 应用结构化 JSON 日志输出到 journald：`journalctl -u sulan-ndr -n 200 --no-pager`；Docker：`docker logs --tail 200 sulan-ndr-center`；部署脚本日志文件路径以安装输出为准。
- 健康端点：`/api/v1/health`（`components.database`、`scheduler`、`event_bus`、`capture`、`websocket{connections, server{available,status,implementation,version,ticket_store}}`），`/api/v1/ready`，`/api/v1/version`。可作为外部探活：`curl -k -fsS https://127.0.0.1:9443/api/v1/health`；`websocket.server` 报告实时推送依赖是否可用（T43 起发布包内置 `websockets 15.0.1`）。
- 体检：`ndrctl doctor` 检查系统/架构/venv/清单/版本一致性/证书/密钥/权限/健康/磁盘/wheelhouse。
- 磁盘关注点：`<data_dir>` 体积（PCAP、还原文件、日志、报告）、`backups/` 增长、SQLite WAL 文件；空间不足会导致抓包/日志入库失败，按保留策略调整或清理。
- 审计：管理员在控制台「系统 / 审计日志」或 `GET /api/v1/audit-logs`（导出 CSV/JSON 时已做公式注入防护）。

### 8.1 采集健康真相与重启恢复（T47 / E-02）

`GET /api/v1/health` 的 `components.capture` 不再是“域存在即 ok”，而是反映真实采集链路：

- 字段：`status`（`ready`/`degraded`/`unavailable`）、`ready`、`raw_capture`、`simulated`、`mode`（`live`/`replay`/`demo`/`idle`）、`reason`、`degraded_reasons`、`capability{available,reason,platform,demo_mode,note}`、`active_task`、`live_tasks`、`active_tasks`、`running_live_tasks`、`runner_alive`、`interface`、`last_packet_at`、`recent_packets`、`recent_window_seconds`（60）、`receiving`、`evaluated_at`、`note`。
- `raw_capture = capability.available && !demo_mode`，`simulated = !raw_capture`。能力探测会尝试打开 `AF_PACKET` 原始套接字，仅 Linux 且具备 root/`CAP_NET_RAW` 时为可用；Windows 始终不可用。
- **`status=ready` 必须同时满足**：能力可用且非 demo 模式；存在运行中的 `live` 非模拟任务；runner 线程存活；最近 60s 内确有报文（`recent_packets > 0`）。否则 `degraded` 并给出机器可读 `reason`：`non_linux_platform` / `no_raw_socket_permission` / `probe_error`、`demo_mode`、`no_live_task`（附 `live_task_not_running` 与 `live_task_paused|failed|pending|stopped|completed`）、`runner_not_running`、`live_task_simulated`、`awaiting_packets`、`packets_stale`。
- 无流量只降级：**不会**为了“看起来正常”而回退到 demo/模拟采集或伪造计数。`NDR_DEMO_MODE=true` 时能力永远视为不可用（`simulated=true`）。
- 排障：若 `status=degraded`，先看 `reason` 与 `capability.note`；`awaiting_packets`/`packets_stale` 表示任务与 runner 正常但网口无流量（检查镜像口接线、`promiscuous`、`bpf_filter`、网卡 up 状态）。

**重启策略 `capture_tasks.restart_policy`**（`none` | `on_boot`）：

- 显式启动的采集任务记录 `on_boot`；`pause`/`stop` 置回 `none`。`live` 非模拟且 `auto_start=true` 创建时默认 `on_boot`，其余默认 `none`。`auto_start` 仅请求期生效，不落库。
- 服务启动时由 `startup_capture_tasks` 恢复：仅 `mode=live`、`is_simulated=false`、`restart_policy=on_boot`、状态非 `paused`（`running/pending/stopped/failed`）的任务会尝试重新启动；`pending/running/paused` 且无 runner 的普通任务会被标记 `failed`（`last_error=服务重启，任务中断`），而 `on_boot` 实时任务保持原状态等待恢复。
- **不允许降级为 demo**：启动恢复时若能力不可用（非 Linux、无权限或 `NDR_DEMO_MODE`），实时任务直接标 `failed` 并写清原因，保留 `on_boot` 以便下次满足条件时再恢复；不会创建/切换为模拟任务。
- **默认实时采集任务**：数据目录不存在 `.capture_auto_created` 标记、无任何 `live` 任务、`NDR_CAPTURE_AUTO_CREATE` 未禁用，且存在推荐的非管理口第二物理网卡时，启动自动创建 `默认旁路采集`（`config.auto_created=true`、`restart_policy=on_boot`）并启动；仅创建一次（标记文件落盘后不再自动创建）。无第二物理网卡只记录提示并跳过，不会回退到管理口或 demo。
- 旧库升级：`deploy/migrate.py` 与 `app/core/db.py::_ensure_schema_compat` 对既有 `capture_tasks` 表增量 `ADD COLUMN restart_policy VARCHAR(16) NOT NULL DEFAULT 'none'`，并仅把旧数据中 `mode='live' AND status='running' AND is_simulated=0` 的行回填为 `on_boot`；其余行为 `none`。迁移幂等，重复执行不重复回填。

### 8.2 生产静态资源缓存与文档端点（E-10）

- 带哈希的构建产物挂载于 `/assets/*`：命中文件返回 `Cache-Control: public, max-age=31536000, immutable`（仅 200/206/304）。
- `index.html` 与 SPA 回退页：`Cache-Control: no-cache, must-revalidate`、`Pragma: no-cache`、`Expires: 0`，升级后用户刷新即可拿到新入口，不会长期缓存旧壳。
- 生产环境（`NDR_ENV=production` 且未显式 `NDR_ENABLE_DOCS=true`）：`/docs`、`/docs/`、`/redoc`、`/redoc/`、`/api/v1/openapi.json` 返回 404 JSON 错误体 `NOT_FOUND`（**不是** SPA 200 回退页）；`/api/*` 未知路径同样返回 JSON 404。开发/测试/演示环境保留文档端点。
- 验证示例：`curl -k -sS -o /dev/null -w '%{http_code}\n' https://127.0.0.1:9443/docs`（生产应为 404）；`curl -k -sSI https://127.0.0.1:9443/ | grep -i cache-control`（应为 `no-cache, must-revalidate`）。

### 8.3 Syslog 日志接入启用步骤（E-05）

**默认不监听 5514**：系统不会自动创建/启动任何 Syslog 日志源，`5514/udp` 与 `5514/tcp` 只有在用户创建并启用 `source_type` 为 `syslog_udp` 或 `syslog_tcp` 的日志源后才会监听（服务重启时会自动恢复已启用且未停用的源）。

1. 在控制台「日志」→「日志源」新建源（或在管理员会话调用 API）：
   ```bash
   curl -k -s -X POST https://127.0.0.1:9443/api/v1/logs/sources \
     -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
     -d '{"name":"syslog-udp","source_type":"syslog_udp","bind_host":"0.0.0.0","port":5514,"enabled":true,"format":"auto"}'
   # 如需 TCP 接入，同样方式创建 source_type="syslog_tcp", port=5514 的源（UDP 与 TCP 传输独立，可同时使用同一数值端口，T44 修复）
   ```
   返回 201 后确认 `status="running"`；端口冲突返回 409 `port_in_use`（换端口或停止占用进程）。
2. 放通防火墙（仅需接入日志的网段）：
   ```bash
   sudo firewall-cmd --permanent --add-port=5514/udp --add-port=5514/tcp
   sudo firewall-cmd --reload
   ```
3. 从日志设备或本机发送测试日志：
   ```bash
   logger -n <管理口IP> -P 5514 -d "<134>1 2026-12-15T12:00:00Z test-host app - - - syslog onboarding test"
   # UDP 也可：printf '<134>Dec 15 12:00:00 test-host app: syslog onboarding test\n' | nc -u -w1 <管理口IP> 5514
   ```
4. 验证入库：
   ```bash
   curl -k -s "https://127.0.0.1:9443/api/v1/logs/entries?source_id=<源ID>&q=onboarding" -H "Authorization: Bearer $TOKEN"
   curl -k -s "https://127.0.0.1:9443/api/v1/logs/stats?source_id=<源ID>" -H "Authorization: Bearer $TOKEN"
   ```
   也可用 `POST /api/v1/logs/parse/preview` 先验证日志格式能否被解析（不写库）。
5. 验证完成后：如为测试源，请在控制台停用/删除（`DELETE /api/v1/logs/sources/{id}` 会同时删除该源的日志条目）；正式源保持 `enabled=true` 即可随服务启动自动监听。

### 8.4 采集与后台写入的锁隔离（t18）

- 实时采集收包线程不再执行数据库写入：过滤后的块进入进程内有界队列，由 `ndr-capture-writer-{task_id}` 后台线程写入。数据库被重查询/其他写者占用时，收包遥测（`recent_packets` 等）继续前进，`/api/v1/health` 的 `reason` 不应再因写入重试而变成 `packets_stale`；若仍出现，先确认网卡是否真有流量，再看下面的日志。
- 日志关键词：`live capture writer hit database lock; retrying in background (task=…, attempt=…, queued_chunks=…)` 表示后台在退避重试同一块（整块事务回滚重试，不会提交半块）；`live capture write backlog full … shedding oldest chunks` 表示队列满，最旧未写块已被丢弃（仅日志/内存计数，当前没有 API 字段）；`live capture writer still draining … keep committing in the background` 表示结束等待超过上限，写入线程仍在后台继续提交，任务状态可能已先行变为 completed/stopped。`live capture flush failed … dropping n packets` 为非锁错误的丢块。
- 可调项：`NDR_CAPTURE_WRITE_QUEUE_CHUNKS`（默认 512，1–8192）与 `NDR_CAPTURE_WRITE_DRAIN_SECONDS`（默认 30，0–600）。数据库长期不可用时调大队列只能延缓丢块，不能替代恢复数据库；不要通过不断重启服务“清队列”（会丢内存中未写块）。默认值无需修改。
- 后台事件：flow 的 IDS 告警、应用识别、DNS/TLS 检测、文件 AV 各自用新短事务并对锁错最多尝试 4 次；告警关联每条规则独立提交。某条规则/应用识别失败只影响该步，不再回滚已提交的检测结果；重试耗尽的该事件会被记录日志后丢弃（EventBus 无重放）。排障时以日志中的 `flow event app identification failed` / `flow event detection failed` / 规则 ID 为线索，结合页面数据复核。
- 边界：队列是内存缓冲，不是持久 MQ；进程崩溃会丢未写块，队列满会按策略丢最旧块。仍有其他后台写者直接竞争 SQLite 单写者；多 worker/多实例与真机高负载未验证，升级后请复验 `/health` 的采集 `recent_packets`/`packets_captured` 与并发 24H 查询。实现与压测见 [PERFORMANCE.md](PERFORMANCE.md) §10，参数见 [DEPLOYMENT.md](DEPLOYMENT.md) §6。

### 8.5 WebSocket 票据与首个握手（t19）

- 一次性 ws-ticket 已移到**进程内有界内存**（TTL 30s、单次原子消费），签发不插入数据库，也不再等待 SQLite 的 30s `busy_timeout`。`POST /api/v1/auth/ws-ticket` 在写锁期间仍应快速返回 201；握手、实时订阅与 4401 吊销检查语义不变，握手仍会读数据库校验用户/API Token。
- 票据存储只支持默认单 worker：不要给同一数据目录启动多个会接收请求的 uvicorn worker，也不要期待重启/换 worker 后旧票据仍可用（重取即可）。容量由 `NDR_WS_TICKET_MAX_ENTRIES` 控制（默认 10000，1–200000）；满时先清过期再淘汰最久票据，warning 关键词 `ws ticket store at capacity`。
- `GET /api/v1/health` 的 `components.websocket.server.ticket_store` 提供非敏感计数：`backend=memory`、`ttl_seconds`、`max_entries`、`outstanding`、`issued`、`consumed`、`expired`、`evicted`；不包含任何票据明文或摘要。计数是每进程内存值，重启归零。
- 审计是尽力而为：正常仍写入 `auth.ws_ticket`；数据库被锁时该请求的连接临时使用 50ms `busy_timeout`，随后恢复，警告 `ws ticket issued but audit skipped: database is busy` 或 `ws ticket issued but audit commit skipped: database is busy` 表示**票据已成功签发，仅本次审计缺失**，不要因此判定签发失败；排障时以审计缺口与写锁源为准。
- 首个 WS 握手长时间无 101 的根因：FastAPI 0.162 惰性构建路由上下文，旧代码把 `/api/v1/ws` 注册在全部 REST 路由之后，首个 WS 匹配会触发所有路由的依赖/Pydantic 模型构建。t19 已把 WS 路由移到健康与业务路由之前，无 ticket 原始升级应先快速收到 101 再按 4401 关闭；不是降低鉴权或放宽超时。该修复只针对首个 WS 路径，未宣称其它 REST 首请求或整体服务冷启动延迟已改善。
- 仍应在升级后用并发 24H 查询下实测 ws-ticket 201 延迟、无 ticket 原始握手的 101→4401 时序以及浏览器重连；本轮只有本机真实 uvicorn 探针与定向测试，没有真机复验。机制与证据见 [PERFORMANCE.md](PERFORMANCE.md) §11，参数见 [DEPLOYMENT.md](DEPLOYMENT.md) §6。

### 8.6 令牌用量、采集进度与后台聚合（t21）

- API 令牌鉴权（`Authorization: Bearer tj_…` / `X-API-Key`）在请求路径只校验并登记用量，不再提交 `last_used_at`/`last_used_ip`。后台线程 `ndr-api-token-usage` 每隔 `NDR_API_TOKEN_USAGE_INTERVAL`（默认 60s，1–3600）最多为同一令牌落库一次，只写最后状态。看到 API 令牌页的 last-used 时间滞后是预期最终一致；排障日志关键词 `failed to persist api token usage` 表示这次尽力更新失败，将在该令牌下一次使用且超过间隔后重试，鉴权本身仍成功。进程退出会丢尚未写入的辅助用量，不要把它当审计记录。
- 实时采集响应/健康里的 `packets_captured`、`bytes_captured` 现在包含「后台写线程已分析但尚未提交」的进度（减去失败丢弃的块），所以可在数据库已提交值之前前进；这是为了避免分析/write-lock 等待期间前端看起来冻结。持久值仍以 SQLite 为准，`flows_parsed` 不加 overlay。t24 起写线程先在独立的短只读会话中确认任务并读取 TLS 密钥，关闭会话后做纯内存分包分析，立即回调 overlay；随后才用 SQLite `BEGIN IMMEDIATE` 等写者槽位并持久化同一份预计算结果。其它写者长期持锁时，WAL 只读会话仍可完成前置读取/分析，等锁与失败重试不会重复分析或重复计数。`BEGIN IMMEDIATE` 仍用于避免先读后写的事务升级立即失败（`SQLITE_BUSY_SNAPSHOT`）反复空转；这是单机 SQLite 的取舍，其它方言保持原路径，不宣称支持多写者。
- 大库 traffic/geo/topology 长窗口后台重建现在共用一把全局闸门，同一时刻只有一个重构建；其余键排队并保持 `computing` 占位（单飞 event 仍存在，调用方等待/降级行为不变）。同一键成功后 `NDR_DASHBOARD_SNAPSHOT_MIN_REFRESH`（默认 30s）内不重启重构建，防止 TTL 短于构建耗时造成刷新风暴。排障时可查内部状态（`long_snapshots.status()`）的 `active_build`、`min_refresh_seconds`、`building` 与 `last_error`；这些不是对外 HTTP 字段。代价是其它长窗口的首次生成可能等到前一个构建完成。
- traffic 同步聚合在 `ix_flows_traffic_cover` 上执行，首次启动/升级到带该索引的版本时由模式兼容迁移补建；大表建索引会花时间（合成 7M 库约 32s）、增加磁盘占用，应放在维护窗口观察启动日志。若旧库尚未补上索引或索引不可用，服务端自动回退旧 ORM 聚合，只慢不报错。`/distributed/stats` 的批次统计优先走 `ix_ingest_batches_received_at`，缺索引时回退可移植分组查询。
- 验证边界：本轮是合成 7M 库、单机 Windows/SQLite 的基准与定向测试；未在真机 v1.0.12 复测，未重跑完整全量 backend pytest。指标与未覆盖边界（如极端并列排序、完整 24h facets、并发多 worker）见 [PERFORMANCE.md](PERFORMANCE.md) §13、评估见 [STORAGE_ARCHITECTURE.md](STORAGE_ARCHITECTURE.md)。

## 9. 检测、特征库与升级源

- 内置 IDS/AV 规则库首次启动引导；规则/特征在控制台「检测引擎与规则」维护，内置规则仅可调启用/严重级别/置信度。
- 在线升级：`/api/v1/signatures/upgrade-sources` 配置 HTTPS 升级源（默认 TLS 校验开启；仅 demo 或显式 `upgrade.allow_http=true` 才允许 HTTP/私网镜像），后台按 `upgrade.interval_minutes`（默认 360 分钟）检查下载、校验 SHA-256、激活；失败不替换当前 active 包，可回滚。状态汇总用 `GET /api/v1/signatures/upgrade/summary`，只检查不下载用 `POST /api/v1/signatures/upgrade/check`，立即升级用 `POST /api/v1/signatures/upgrade/run`，恢复内置特征库用 `POST /api/v1/signatures/builtin/{kind}/restore`。
- 离线升级：`POST /api/v1/signatures/packages/import` 上传签名包（校验格式与 checksum）→ 激活 → 必要时回滚。内置规则与自定义规则隔离，升级不覆盖自定义规则。
- 可在 `GET /api/v1/signatures/status` 查看当前版本；升级源真实外网下载在当前环境**未实测**，首次上线请先导入离线包验证流程。

## 10. 分布式探针运维

探针以独立发布 ZIP `sulan-probe-<version>-linux-x86_64.zip`（仅 x86_64）交付（位于仓库根 `releases/` 或 `offline-all` 的 `probe/` 子目录），包内自带一键安装器 `install-probe.sh`、所需代码、离线 `wheelhouse/x86_64` 与 systemd 单元模板；目标主机无需复制中心仓库。完整步骤、选项与排障见 `deploy/probe/README.md`。v2.0.1 起不提供 aarch64 探针包。

```bash
# 中心（管理员）创建一次性注册令牌（也可在控制台「分布式」页操作）
curl -k -s -X POST https://127.0.0.1:9443/api/v1/distributed/enrollment-tokens \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"description":"edge-01","group_name":"edge","max_uses":1,"expires_in_hours":24}'
# 探针主机：保存一次性令牌到 600 文件，取对应架构探针 ZIP 并校验 SHA256SUMS
# 解压可用 python3 -m zipfile -e <zip> .（最小化系统可能无 unzip），也可直接 --bundle 安装
python3 -m zipfile -e sulan-probe-1.0.0-linux-x86_64.zip . && cd sulan-probe-1.0.0
# 或在解压后的目录外直接：./install-probe.sh --bundle sulan-probe-1.0.0-linux-x86_64.zip ...
sudo ./install-probe.sh --center https://<center>:9443 \
  --token-file /root/enroll.token --name probe-edge-01 --interface eth0 \
  --ca-cert /root/center-ca.pem       # 中心自签证书；受控测试也可显式 --insecure
sudo ./install-probe.sh status
```

- 中心地址应为根地址（无需 `/api/v1`），默认 https；探针安装到 `/opt/sulan-probe`，数据目录 `/var/lib/sulan-probe`（`node.json` 600、`queue.db`、`pcaps/`），专用用户 `sulan-probe`，systemd 单元 `sulan-probe.service`（`CAP_NET_RAW`、`PYTHONDONTWRITEBYTECODE=1`）。探针凭据保存在 `<data_dir>/node.json`，注册令牌只显示一次，安装器经 600 临时文件/环境变量传递，不写入 `probe.env`/日志/命令行参数；首次安装成功后删除令牌文件。
- 分组以注册令牌 `group_name` 为准；`--group`/CLI `--group-name` 仅本地回退提示。安装器不支持 `--token`。安装失败自动回滚，不留半成品服务；`--dry-run` 可只校验与打印计划；`--no-start` 只安装不启动。
- 默认 `PROBE_CAPTURE_MODE=live`：使用 `--interface` 指定网卡做真实旁路采集（需要 `CAP_NET_RAW`）；未指定网卡、无权限或抓包异常时告警并回退演示/回放（不代表抓包正常）。回放/演示可编辑 `/opt/sulan-probe/probe.env` 的 `PROBE_PCAP`、`PROBE_CAPTURE_MODE=demo`/`off`，然后在探针主机执行 `systemctl restart sulan-probe`；手动前台排障先 `systemctl stop sulan-probe`，再以 `PROBE_ENV_FILE=/opt/sulan-probe/probe.env /opt/sulan-probe/app/deploy/probe/run_probe.sh run --pcap <file> --no-demo` 透传 CLI 参数。
- 升级：用同架构新版本探针 ZIP（可直接 `sudo /opt/sulan-probe/install-probe.sh install --bundle /root/sulan-probe-1.0.1-linux-x86_64.zip --center https://<center>:9443 ...`，或解包后执行 `install-probe.sh`；已有 `node.json` 且中心一致时无需令牌，自动复用节点身份）；失败自动回滚；成功后仅保留新 venv。
- 卸载：`sudo /opt/sulan-probe/install-probe.sh uninstall` 停止/禁用服务并删除单元、程序与专用用户；默认保留 `/var/lib/sulan-probe` 数据，**`--purge` 才删除数据目录**。
- 探针单元：`/etc/systemd/system/sulan-probe.service` 的 `ExecStart=/bin/sh /opt/sulan-probe/app/deploy/probe/run_probe.sh run`（不是 venv Python 直接执行脚本），`StartLimitIntervalSec`/`StartLimitBurst` 位于 `[Unit]`；`run_probe.sh` 将 `NDR_DATA_DIR` 默认设为探针数据目录（`.secret` 600 归属 `sulan-probe`）。如日志出现 `SyntaxError`/`Unknown key name 'StartLimitIntervalSec'`/`cannot persist secret key`，请使用 T55 及之后的探针包并重新安装。
- 探针每 30 秒心跳；中心 90 秒无心跳标 `offline`，恢复后自动回 `online` 并补传；本地 SQLite 队列断网续传、批次 `batch_id`+校验和幂等，超队列上限丢最旧并计入 `dropped_count`。
- 中心节点页可下发 `reload_config` / `sync_now` / `restart_capture` 等命令；`upgrade` 命令只回执版本，实际升级由新探针包安装器完成；健康判定与积压见 `GET /api/v1/distributed/nodes/{node_id}`。日志：`journalctl -u sulan-probe -f`。
- 中心只读部署信息接口 `GET /api/v1/distributed/probe-deploy-info`（viewer+）返回包名、安装命令模板与要求，不包含令牌/密钥。
 - 验证边界：安装器通过 `deploy/tests/verify_probe_install.sh` 在本地 mock HTTPS 中心、mock systemd/useradd/chmod 与 sysroot 下验证（**T75 最终包仍为 145 项断言通过**，含 ZIP 安全解压、独立 `install-probe.sh --bundle ZIP --dry-run` 与安装/升级后 `app/LICENSE` 校验）；**T55 曾在旧实验主机 openEuler 24.03 x86_64 真实 systemd 完成单探针安装（`--ca-cert`）/注册/心跳/ens192 live 采集上报/`uninstall --purge` 清理**（期间修复用户创建先于 chown、unit `ExecStart=/bin/sh .../run_probe.sh run`、`StartLimit*` 移到 `[Unit]`、`run_probe.sh` 设置 `NDR_DATA_DIR`）；该旧主机已由用户取消，T64/T66/T75 未再在旧主机安装 ZIP 版探针。**当时真实 aarch64、多探针并发与断网续传未验证；T8 WSL2 等价环境记录见下条**。首次上线请按 `deploy/probe/README.md` 在目标主机确认服务、日志、中心在线与抓包计数。
 - **T8（2026-12-18）WSL2 等价 Linux 真实验收（源码临时构建 1.0.12，未发布、未改版本）**：WSL2 Debian 12.15 x86_64 + Python 3.11.2，systemd 可用但整体 degraded 仅因 `kmod-static-nodes.service` 失败；用临时 ZIP 与本地自签 HTTPS 中心完成真实一键安装（`--ca-cert`、`--interface lo`），服务 active/enabled，中心节点 wsl-lab/probe-82bb57c7 online、version=1.0.12。受控环回 TCP 报文确实经该 probe_id 入库；PATCH 后 config_version=2，ping/reload_config/stop_capture/start_capture 命令回执 success，停止采集窗口内端口 47822 为 0 条，恢复后端口 47823 5 条完成流全部入库。终止中心而保持服务运行的断链窗口内，服务持续抓包并把 flows/pcap 留在持久队列、失败批 attempts 增长；重启同一中心/DB 后自动补传，5 条标记流入库且 offline_marked_records_still_pending=0。**生成 6 条连接却仅观察到 5 条完整成流，缺失 1 条根因未确认，不能宣称无损采集**；恢复后成功心跳的遥测 `last_error` 仍为上次 `Connection refused`。同版本重复安装（无令牌）复用原 node_id、保留 config_version=2 与数据并 active；未验证跨版本升级/失败回滚；`uninstall --purge` 后独立断言 exit 0，程序/数据目录和 unit 不存在、sulan-probe 用户不存在、服务 inactive/not-found。这些结果不外推到生产网卡、aarch64、多探针或公网证书。

## 11. 日常安全巡检清单

- [ ] `ndrctl status`、`ndrctl doctor` 无异常；`/api/v1/health` 为 `ok`。
- [ ] `ndr.env` 与证书私钥权限 600，属主正确；未在聊天/工单/截图泄露初始口令。
- [ ] 管理员账号数量、角色最小化；离岗/离职账号已停用；API Token 无冗余且定期轮换。
- [ ] `response.live_enabled`、`host.ops_enabled` 与相应环境变量保持 `false`，除非已完成书面变更评审与演练。
- [ ] `NDR_TRUSTED_PROXIES` 仅包含实际代理地址；反向代理已设置安全头并覆盖客户端 XFF。
- [ ] 备份任务成功、归档可读、异地副本存在；`.secret` 与数据库同一备份点。
- [ ] 部署为单个 uvicorn worker（WS 票据/EventBus 为进程内状态）；`GET /api/v1/health` 的 `websocket.server.ticket_store.backend=memory`、容量与 `outstanding` 正常。
- [ ] 磁盘余量与数据保留设置匹配；`/audit-logs` 有异常登录/高危操作可追溯。
- [ ] 特征库版本与最近升级结果正常；探针在线、队列积压与 `dropped_count` 正常。
- [ ] 通知渠道/上报目标为受控地址（出站 SSRF 防护禁止私网/回环/元数据与重定向）。

## 12. 排障与常见问题

| 现象 | 排查与处理 |
|---|---|
| `ndrctl status` 报未安装（退出码 3） | 确认 `--sysroot`/`--install-dir` 与安装时一致；检查 `install.json` 是否存在 |
| 服务起不来 / 健康检查失败（退出码 4） | `systemctl status sulan-ndr`、`journalctl -u sulan-ndr -n 200 --no-pager`；检查 9443 占用 `ss -lntup | grep 9443`、证书路径与权限、`data/` 权限（运行用户 `ndr` 可写） |
| 升级失败自动回滚 | 查看终端输出的 `pre_upgrade_*` 备份路径与失败步骤；`ndrctl doctor`；必要时 `ndrctl restore <pre_upgrade 备份> --yes` |
| 恢复后仍不健康（退出码 5） | 保留现场，检查数据库/证书/磁盘；从 `pre_restore_*` 或异地备份恢复；查看日志后再重试 |
| 离线安装报 wheel 不匹配 | 确认目标机为 x86_64、`python3 --version` 为 3.11；`python3 deploy/wheelhouse/verify_wheelhouse.py --requirements backend/requirements.txt` |
| 在线安装 Python 依赖时想查看进度 | T66 起终端实时显示 `[pip]` 关键行与 `[pip 进度]` 阶段/已发现/已下载/已安装/当前/耗时；完整 pip 原始输出写入本次部署日志（路径在摘要输出）。安装失败时终端保留真实 pip 退出码、`[pip] 失败` 与日志末尾 20 行，离线/网络/软件源排查见提示 |
| 离线安装报缺 wheelhouse/Win wheel | 使用完整 Linux x86_64 离线包（x86_64 或 offline-all）；Windows/macOS wheel 不能用于 Linux；aarch64 不受支持 |
| 登录 401 `invalid_credentials` | 用户名或口令错误、账号锁定中或已停用（统一提示以防枚举）；等待锁定窗口（默认 15 分钟）或由管理员解锁/重置 |
| 登录后 403 `password_change_required` | 首次登录必须改密；改密前仅少数认证端点可用，WS 票据也会被拒 |
| WebSocket 连接被关闭 4401 | 票据缺失/过期/重复使用或账号需改密/被停用；先用 `POST /api/v1/auth/ws-ticket` 取新票据（30s 一次性） |
| `POST /auth/ws-ticket` 返回 500 或浏览器重连卡住 | t19 起签发已不再写 SQLite，写锁期间不应再超时；确认版本、是否另有旧 worker、是否多 worker 导致内存票据不共享。健康里的 `ticket_store` 可看 issued/consumed/evicted/outstanding；若日志为 `ws ticket issued but audit ... skipped: database is busy`，票据本身已签发，应查写锁源而不是重试刷接口 |
| 首个 WebSocket 握手等不到 101 / 超时 | t19 已把 WS 路由前置以避开 FastAPI 惰性路由上下文冷构建；检查是否运行旧版本或反向代理是否延迟 Upgrade。无效票据的预期行为是先 101 再立即以 4401 关闭 |
| 页面/API 经反向代理报 HSTS/CSP 或 WS 失败 | 检查代理是否保留安全头、WS Upgrade 头与 `X-Forwarded-Proto https`，并确认 `--forwarded-allow-ips`/`NDR_TRUSTED_PROXIES` 只信本机代理 |
| `ndrctl doctor` 报证书 30 天内过期 | 按 §7.1 替换证书后 `ndrctl restart` |
| Syslog 日志源收不到数据 | 先确认已创建并启用 syslog 源（**默认不监听 5514**，见 §8.3；`ss -lunpt | grep 5514` 可确认监听），再检查 5514/udp+tcp 防火墙与端口占用、源状态是否为 running、`GET /api/v1/logs/stats`；端口被占用时改源端口或停用冲突进程 |
| 响应动作一直 `pending_approval` | 默认 `response.require_approval=true`；管理员在响应页审批或 `POST /api/v1/response/actions/{id}/approve`；live 模式动作恒需审批 |
| 响应/主机操作返回 `HOST_OPS_DISABLED`/`LIVE_MODE_DISABLED` | 对应开关默认关闭；开启需环境变量 + 系统设置 + 重启生效，并完成风险评估 |
| 非 Linux 上重启服务/改网卡/重启主机返回 `simulated:true` | 预期行为：非 Linux 不执行特权操作，仅返回模拟结果；Linux 上需要确认令牌与相应开关 |
| AI 返回 `is_fallback=true` / `provider=fallback` | 未配置可达的远程 Provider 或服务关闭，系统按本地规则降级（不返回 5xx），可在 AI 设置中配置 Provider 并测试 |
| 通知渠道发送失败/停留在 `retrying` | 检查地址是否为公网可达（SSRF 防护拒绝私网/回环/元数据）、网络/DNS、渠道配置；后台按退避重试至上限，审计与投递记录可查 |
| 广播未播报 | 检查 `broadcast.quiet_hours`/手动抑制/过期时间；大屏播报依赖浏览器音频策略，需要用户手势后才能发声，静音时仍会 ACK 并显示文本 |
| 磁盘持续增长 | 调整 `retention.*`、清理 PCAP/还原文件/报告，检查 `backups/` 数量与日志量 |
| 审计写入失败/回滚丢失 | 已知残余风险：审计与业务同事务（`SECURITY_REPORT.md` §5.1），失败请求审计由域内显式提交；关键变更请同时保留外部操作记录 |

## 13. Windows 本地演示模式运维

```bat
scripts\start-windows.bat            REM 默认 http://127.0.0.1:8000/，演示模式并自动种子
scripts\start-windows.bat 8080       REM 指定端口
scripts\stop-windows.bat             REM 依据 data\ndr.pid 停止进程树
```

- 首次启动会在 `data\initial_admin_password.txt` 生成随机管理员口令（日志只打印路径，不打印口令）；或启动前在环境设置 `NDR_INITIAL_ADMIN_PASSWORD`。首次登录强制改密。不要使用或传播旧版固定默认口令。
- 冒烟：`python -B scripts\smoke_backend.py`（写 `docs/SMOKE.md`，最近全量 T72：**88/88 passed, 0 failed，32.8s**）；后端全量测试 `cd backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests -o addopts= -q --tb=short -p no:cacheprovider`（**T72 最近全量：1023 passed / 31 deselected（测试收集去重，非 skip）/ 3 warnings / 0 failed/error/skipped，退出码 0**）；前端 `npx tsc --noEmit`、`npx vitest run`（**63 文件 497 用例**）、`npm run build` 均通过。
- 冒烟：`python -B scripts\smoke_backend.py`（写 `docs/SMOKE.md`，最近全量 T55：**88/88 passed, 0 failed，36.0s**）；后端全量测试 `cd backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest -q --tb=short --no-header -p no:warnings`（**T64 最近全量**：957 项用例全部通过，0 failed/error/skipped，退出码 0；T75 未改业务代码，T75 定向回归 core + system 离线升级 + intel **136 passed（收集 136、退出码 0）**）；前端 `cd frontend && npm run typecheck && npm test && npm run build`（**T64 最近全量**：tsc 0 错误、Vitest **47 文件 / 390 用例通过**、构建成功；T75 未改前端代码）；探针安装器 `verify_probe_install.sh` **145 项断言通过**（T66 最终包复跑）；部署验证 `verify_deploy.sh` 对 T75 最终 `offline-all` ZIP **19 段（1–18 + 2b）隔离验证 PASS=661 / FAIL=0**（新增第 18 节系统内离线升级：helper 自测 109 项 + 安装/卸载/旧包兼容断言），详见 `docs/DEPLOYMENT_VERIFICATION.md` T75 节。历史时点：T66 verify PASS=493（18 段）；T64 后端 957 passed、冒烟（T55）88/88、前端 47 文件/390 用例、verify PASS=418、探针 PASS=145；T55 verify PASS=387；T44 后端 861 passed；T43 core+security 133 passed；计数以 `docs/QA_REPORT.md` 与 `docs/DEPLOYMENT_VERIFICATION.md` 为准。
- 演示模式默认启用：`NDR_DEMO_MODE=true`、`NDR_SEED_DEMO=true`，抓包/防火墙/主机操作均为模拟或回放并显式标注；Windows 下不存在真实 Linux 特权操作能力。

## 14. 已知限制与残余风险
- **真实 openEuler 实机验证**：旧实验主机 `192.0.2.138` 已由用户取消（T33/T41/T43/T44/T55/T64 记录仅作历史沿革）。**T72** 在新正式主机 `203.0.113.10`（`198.51.100.20`，openEuler 24.03 LTS-SP4 x86_64，6 核/30 GiB，Python 3.11.6，systemd 255，SELinux Enforcing）完成：既有安装升级到最终构建 `1.0.0.20261216033959.nogit`；`sulan-ndr.service` active/enabled；`ndrctl doctor` PASS=22/WARN=0/FAIL=0；`firewalld` 启用并永久放通 `9443/tcp`、`5514/udp`、`5514/tcp`；HTTPS 9443 证书 `CN=sulan-ndr`（SAN 含 203.0.113.10/127.0.0.1/localhost）、CSP/HSTS/X-Frame-Options/nosniff/no-referrer 安全头、`/docs` `/redoc` `/openapi.json` 404、静态资源 `immutable`、`no-cache` HTML；`/api/v1/health` capture live `enp2s0f1` ready、websocket 15.0.1；管理口 `enp2s0f0`、采集口 `enp2s0f1`（无 IP，promisc）；控制台系统内离线升级（H→最终构建）真实成功、备份/旧 release 保留、审计可见、临时上传清理、管理员密码摘要与 `must_change_password=0` 不变；ET Open 内置升级源真实公网下载转换/激活/回滚、IOC 内置源探测、env gate API 409 details、释放演示入口隐藏与 `DEMO_DISABLED`、2FA/静默时段/AI 降级/4 主题×3 视口回归；Playwright 38 项检查 42 张 `output/capture/t72-*.png` 无 console/page error 与重连横幅。详情见 `docs/DEPLOYMENT_VERIFICATION.md` T72 节、`docs/UI_QA.md` §19。
- **未验证的外部联动**：真实防火墙 live 外呼与真实设备联调、真实企业微信/飞书/钉钉/邮件(SMTP)投递、真实远程 AI 服务（T55 使用本机 OpenAI 兼容 mock 验证真实调用链与降级；T72 仅验证本地降级）、公网 GeoIP 升级源下载（T34 内置离线库可用；DB-IP 源 HEAD 可达但未触发下载）；**特征库升级**：T72 已在实机以真实 ET Open 公网源完成下载/转换/激活/回滚；**IOC 订阅源**：内置 3 源可读/可探测（Emerging Threats 真实 HTTP 200，解析 1787 条唯一 IOC），其余大型/慢源未逐一完成真实入库同步；模拟/降级路径均有测试。
- **未验证的外部联动**：真实防火墙 live 外呼与真实设备联调、真实企业微信/飞书/钉钉/邮件(SMTP)投递、真实远程 AI 服务（T55 使用本机 OpenAI 兼容 mock 验证了真实调用链、`is_fallback=false` 与默认/降级切换；真实公网/第三方模型仍未联调）、在线特征库升级源下载、公网 GeoIP 升级源下载（T34 内置离线库已在实机可用）。模拟/降级路径均有测试。
- **令牌存储**：前端仍将 access/refresh 令牌存于 `localStorage`（已由严格 CSP/HSTS/无内联脚本/净化缓解），彻底改为 HttpOnly Cookie/内存令牌列入 v1.1（`SECURITY_REPORT.md` §5.2）。
- **容器用户**：Dockerfile 仍以 root 运行（见 §5.3 缓解与建议）；生产优先原生 systemd。
- **审计事务**：`write_audit` 与业务同事务 savepoint，主事务回滚会丢弃审计行；失败请求审计由各域显式提交（§5.1）。
- **限流**：登录限流为单进程内存计数，多 worker 部署不共享；默认单 worker，生产如扩 worker 请在网关层限流。
- **依赖安全**：`backend/requirements.lock` 已固定精确版本；pip hash 与 `pip-audit`/`npm audit` 未在离线环境运行，建议 CI 定期执行。
- **探针令牌参数**：一键安装器只接受 `--token-file` 或环境变量 `PROBE_ENROLL_TOKEN`（拒绝 `--token`）；原始 `python -m probe` CLI 的 `--token` 仅为兼容保留，推荐 `--token-file`/`NDR_ENROLL_TOKEN` 避免进程列表泄露（§5.6）。
- **沙箱能力**：文件沙箱/样本分析仅静态分析与模拟，**不执行恶意样本**；不提供主动扫描/漏洞利用/串接阻断；真实恶意样本分析需在隔离环境并遵守法规。
- **唯一管理员口令重置**：无离线 CLI 重置命令；请保留双管理员并做好备份。
- **浏览器音频**：TTS 由浏览器 `speechSynthesis`/提示音完成，受自动播放策略限制，需要用户交互解锁；服务端不合成/存贮音频。

## 15. 相关文档

- [README.md](../README.md)：项目总览、快速开始与 openEuler 24.03 LTS 部署指南。
- [docs/DEPLOYMENT.md](DEPLOYMENT.md)：安装脚本、离线包、Docker、验证记录与实机验收步骤。
- [docs/SECURITY_REPORT.md](SECURITY_REPORT.md)：安全整改逐项对账、残余风险与未验证边界。
- [docs/QA_REPORT.md](QA_REPORT.md)：全链路验收与质量报告（T20 基线；T55/T64 终验见 §13/§14 与部署验证文档）。
- [docs/API.md](API.md)、[docs/ARCHITECTURE.md](ARCHITECTURE.md)、[docs/OWNERSHIP.md](OWNERSHIP.md)。
- [deploy/probe/README.md](../deploy/probe/README.md)：分布式探针部署与离线续传。
- [deploy/certs/README.md](../deploy/certs/README.md)：证书生成与替换。
- [docs/SMOKE.md](SMOKE.md)：后端全链路冒烟报告。
- [docs/DESIGN_SYSTEM.md](DESIGN_SYSTEM.md)、[docs/UI_QA.md](UI_QA.md)：界面与走查。
