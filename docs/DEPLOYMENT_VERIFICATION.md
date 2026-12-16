# 溯澜 NDR 真实主机部署与发布验证记录（T72，含 T75/T55 历史）

> 最后更新：2026-12-16（Asia/Shanghai）｜ 执行：platform-engineer（T72）｜ 本记录以 T72 最终构建为最新；T75/T55 等历史结论保留在第 9 节，不再作为当前发布证据。

## 1. 结论摘要

- 最终交付物：仓库根 `releases/` 五份 ZIP（中心 x86_64 / aarch64 / offline-all + 独立探针 x86_64 / aarch64）与 `SHA256SUMS`，构建 **`1.0.0.20261216033959.nogit`**，`VERSION=1.0.0`。所有包 `RELEASE.json` 为 `edition=release`、`license=MPL-2.0`，顶层含 MPL-2.0 `LICENSE`（16,726 字节、373 行、SHA-256 `fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85`）；中心包不含 `backend/app/seeds`、`backend/app/domains/capture/demo_pcap.py`、`scripts/seed_demo.py`、`scripts/smoke_backend.py`；探针包不携带演示回退。
- 本地最终门禁：`verify_deploy.sh` 19 段（1–18 + 2b）**PASS=680 / FAIL=0**（退出码 0，含 helper 自测 115 项）；`verify_probe_install.sh` **PASS=150 / FAIL=0**；`verify_wheelhouse.py --lock` PASS（双架构各 36 wheel）；后端全量 pytest **1023 passed / 31 deselected（重复 wrapper 收集去重，非 skip）/ 0 failed / 0 error / 0 skipped / 3 warnings**；`scripts/smoke_backend.py` **88/88**（32.8s）；前端 `tsc --noEmit` 0、Vitest **63 文件 / 497 用例**、`npm run build` 成功（`index-CUAAQQPE.js` 1,942,256 B、`index-Dnmq5ZNP.css` 94,777 B）；`bash -n` 与 Python 语法检查通过；发布敏感扫描 10 个标签 `violations=0`、`extra_literal_hits=0`；零 pyc、零旧品牌。
- 真实主机：新正式主机 `203.0.113.10`（同时为 `198.51.100.20`，openEuler 24.03 LTS-SP4 x86_64）从既有 release `1.0.0-20261215140854` 升级至 T72 最终构建；完成 systemd/health/ready/version、firewalld、HTTPS 安全头与文档关闭、`doctor`、管理员保护、采集（`enp2s0f1`）与 WebSocket 验证；控制台 `/system/upgrade` 真实上传正式离线 ZIP 完成系统内离线升级；新功能/环境门控/内置升级源/IOC 源/release 隐藏演示/4 主题×3 视口 UI E2E **38 项检查通过、42 张截图（升级流程 12 + UI 31 次/30 唯一文件）**；ET Open 内置升级源真实公网下载升级并回滚。
- 旧实验主机 `192.0.2.138` 已由用户取消，不再联系、不再作为任何当前证据；历史记录仅作沿革。

## 2. 最终发布物（T72 终建）

| 文件 | 大小（字节） | SHA-256 |
|---|---:|---|
| `sulan-ndr-1.0.0-linux-x86_64.zip` | 23,167,371 | `35324063f734ef5af1d642eadbc2bd3309a64dbb288cd64578872ebe064fc002` |
| `sulan-ndr-1.0.0-linux-aarch64.zip` | 22,971,972 | `c09f210df68d78caeeef00078097a4fa798dcd15b5ddd12d2415bf2a1efa04ff` |
| `sulan-ndr-1.0.0-offline-all.zip` | 82,106,884 | `d71c0713f11602673642947c96fe3eebceee659858726f1e1ec7e82df6ea6f08` |
| `sulan-probe-1.0.0-linux-x86_64.zip` | 21,494,808 | `0d4cd2904d0c2ddc273b56370bdac55f121be10fcf565d4daadc6e0ec03db104` |
| `sulan-probe-1.0.0-linux-aarch64.zip` | 21,299,410 | `78049767a162a991af1929f82b95b3291bd7c80e46151521cf310019b0329fcb` |

- 校验：仓库根 `sha256sum -c releases/SHA256SUMS` 全部 OK；安装前在目标机以同样方式校验。
- 构建号 **`1.0.0.20261216033959.nogit`**（无 `.git` 环境，`git_commit=nogit`）；发布包内文档与 `RELEASE.json` 为终建前快照，版本、大小、SHA-256 与最新验证记录以仓库根 `releases/SHA256SUMS` 与根文档为准。
- 每个 ZIP 顶层含 `README.md`、`install.sh`、`VERSION`、`LICENSE`、`RELEASE.json`、`backend/`、`frontend/dist/`、`deploy/`、`scripts/`、`docs/`、`manuals/`；offline-all 内嵌 `probe/` 双架构探针 ZIP；wheelhouse 各 36 wheel（30 pure + 6 native）。

## 3. 本窗口变更与发布修复（T67–T80 + T72/T74/T75/T76）

1. **release edition 全链路**：`build-release.sh`/`build-probe-release.sh` 剥离 `backend/app/seeds`、`backend/app/domains/capture/demo_pcap.py`、`scripts/seed_demo.py`、`scripts/smoke_backend.py` 并断言，原包清单不再包含后两者；`RELEASE.json` 写 `edition=release`；`install.sh` 写 `NDR_EDITION=release`；探针 `probe_entry.py` 在 release 下不回退演示；后端 release 下隐藏/拒绝演示入口与演示任务（`DEMO_DISABLED`）。
2. **环境门控（T70/T67）**：`response.live_enabled` / `host.ops_enabled` 受环境变量与设置双门控；设置页显示锁定与启用步骤、锁定项不进入保存草稿；API 直接开启返回 409（`LIVE_MODE_DISABLED` / `HOST_OPS_DISABLED`）并带完整 `details`；对应环境关闭时不会误触普通设置保存失败。
3. **内置升级源与 IOC 源（T68/T69/T79/T80）**：内置特征库升级源（ET Open、URLhaus）不可删除、核心字段锁定、可测试/升级；内置 IOC 订阅源 3 个（ShadowWhisperer、Phishing.Database、Emerging Threats）不可删除、许可证/归属展示、测试/同步；写入操作管理员权限，错误信息脱敏。
4. **系统内离线整机升级（T74/T75/T76）**：`/system/upgrade` 页面支持能力检测、上传正式 ZIP（本地 SHA 计算与 SHA-256/SHA256SUMS 文本匹配）、428 自动确认令牌与确认弹窗、作业 queued→validating→upgrading→restarting→succeeded、重启期间轮询恢复、失败/回滚与脱敏日志、历史记录；后端 `offline_upgrade.py` 与 root 助手校验 SHA-256/路径/许可/版本/架构/edition 后调用 `install.sh upgrade`。
5. **T72 实机发现并修复的缺陷**：
   - 离线升级 edition 白名单缺少 `release`（后端 `ALLOWED_EDITIONS` 与 `deploy/offline_upgrade_helper.py`）导致正式包 422 `EDITION_INVALID`，两处均补入 `release` 并新增 release 合法包/bogus 拒绝自测；
   - 系统内升级由 root 助手（UMask 0027）新建 release 文件权限为 750/640 root:root，运行用户 `ndr` 无法进入导致 `CHDIR Permission denied`；`install.sh prepare_release` 显式 `chmod 755` releases/release 并 `chmod -R u+rwX,go+rX <release>`，`sulan-ndr-offline-upgrade.service.in` 改 `UMask=0022`；verify 新增 18.1 与 18.5（`umask 077` 安装回归，mock `chmod` 记录）；
   - `GET /api/v1/distributed/probe-deploy-info` 仍返回 `.tar.gz` 包名与 `tar -xzf`，与 T64 起 `.zip` 发布包不一致；统一改为 `.zip` 与 `python3 -m zipfile -e`，测试/文档同步；
   - 文档/手册同步：`docs/API.md`、`docs/modules/distributed.md`、`manuals/API文档.md`（补齐内置源、IOC 源、离线升级端点与 edition/门控说明）、`manuals/操作手册.md`（升级页、门控、release 演示策略、内置源）、`manuals/安装部署手册.md`（firewalld、控制台系统升级全流程）、`docs/CONTRACT_CHANGES.md` 追加 t72/t76 行。

## 4. 本地验证门禁

| 命令 | 结果 |
|---|---|
| `verify_wheelhouse.py --lock`（`requirements.txt`/`requirements.lock`，`--no-write`） | RESULT PASS；x86_64/aarch64 各 36 wheels（30 pure + 6 native），lock 36 固定版本一致 |
| `bash deploy/tests/verify_deploy.sh --bundle releases/sulan-ndr-1.0.0-offline-all.zip`（从最终 ZIP 解压冻结源码树） | **19 段（1–18 + 2b）PASS=680 / FAIL=0**，退出码 0（`VERIFY_RC=0`）；含第 18 节 helper 自测 115 项、18.1 UMask=0022、18.5 umask 077 权限回归、发布包 release/去演示与 LICENSE 断言 |
| `PROBE_TEST_PACKAGE=releases/sulan-probe-1.0.0-linux-x86_64.zip bash deploy/tests/verify_probe_install.sh` | **PASS=150 / FAIL=0**（ZIP 安全解压、独立 `install-probe.sh --bundle --dry-run`、安装/升级/回滚/卸载、令牌不泄漏、LICENSE、edition=release、无演示模块） |
| `cd backend && PYTHONDONTWRITEBYTECODE=1 python -B -m pytest tests -o addopts= -q --tb=short -p no:cacheprovider` | **1023 passed, 31 deselected, 3 warnings in 891.05s**，退出码 0（0 failed/error/skipped；31 deselected 为 `tests/domains/conftest.py` 对 `tests/domains/test_distributed.py` wrapper 与 `tests/distributed` 规范项的收集期去重，同一测试只执行一次；3 warnings 为既有 `logs/parser.py:905` SyntaxWarning、DupLication 等，不涉及失败） |
| `python -B scripts/smoke_backend.py --no-markdown` | **88 passed, 0 failed / 88 checks**，32.8s，退出码 0 |
| `cd frontend && npx tsc --noEmit && npx vitest run && npm run build` | tsc 0 错误；Vitest **63 文件 / 497 用例通过**（无 skip/xfail）；build 成功（2675 modules，`index-CUAAQQPE.js` 1,942,256 B、`index-Dnmq5ZNP.css` 94,777 B） |
| `bash -n`（全部 shell 脚本）与 Python AST/语法检查 | 通过 |
| 发布敏感扫描（staging/archive 中心/探针/offline-all 共 10 标签） | 全部 `result=PASS`、`violations=0`、`extra_literal_hits=0`；files 计数：中心 319、探针 233、offline-all 825（archives 2/3）；零 pyc、零旧品牌 |
| OpenAPI/API 文档对账 | T67/T68/T69/T74/T79 新增端点与字段已覆盖；`docs/API.md` 311 端点（原 307 + 补齐 4 个 `/capture/tls/keys*` 端点）、`manuals/API文档.md` 同步补齐 |

**说明**：`verify_deploy.sh` 是 Windows + Git Bash + mockbin/sysroot 隔离模拟；其第 16 节在宿主 Python 上真实执行 uvicorn WebSocket Upgrade；第 18.2 在真实 Python 子进程运行 helper 自测；不替代真实 openEuler 主机验收（实机见第 5 节）。

## 5. 新主机 203.0.113.10（198.51.100.20）部署与升级

环境（T73 预检 + T72 实机确认）：openEuler 24.03 (LTS-SP4) x86_64；6 vCPU（Intel Xeon E5-2603 v3）/ 30 GiB 内存；Python 3.11.6；systemd 255；SELinux Enforcing；初始无 Docker/nginx；管理口 `enp2s0f0`（203.0.113.10/26、/24、198.51.100.20/24，MTU 1280），采集口 `enp2s0f1`（无 IP、promisc、1000 Mb/s）；外网 ET Open/DB-IP/百度可达，github.com/pypi.org 超时，镜像站可达；主机原由用户/前序部署安装 `sulan-ndr.service`（release `1.0.0-20261215140854`，build `1.0.0.20261215132704.nogit`，`admin` 仅 1 个用户；T73 只读预检时 `must_change_password=1`，T72 升级前已为 0，本轮未读取或重置既有管理员口令），按升级路径升级并保留原数据。

- **升级前**：备份/记录 `/opt/sulan-ndr/install.json`、release、admin 密码散列摘要（仅内存比对，不写入文档/日志）、`ndr.env` 键状态；关闭旧安装遗留的无效初始口令键（升级后 `NDR_INITIAL_ADMIN_PASSWORD` 键数为 0，`ndr.env` 权限 600 root:root）。
- **CLI 升级**：上传 `releases/sulan-ndr-1.0.0-offline-all.zip` 与 `SHA256SUMS` → 远端 `sha256sum -c` → `python3 -m zipfile -e` 解压 → `sudo bash install.sh upgrade --bundle <zip> --yes` 退出码 0；生成自动备份 `backups/pre_upgrade_*`，旧 release 保留，`install.json` 记录 `previous_release_dir`；`/api/v1/version` 返回 build `1.0.0.20261216033959.nogit`、name `Sulan NDR`、edition `release`。
- **服务与体检**：`systemctl is-active/enabled sulan-ndr` = active/enabled；`ndrctl doctor` **PASS=22 / WARN=0 / FAIL=0**；`/api/v1/health` ok（database/scheduler/event_bus 与 capture ready：live `enp2s0f1`、receiving、websocket server `websockets 15.0.1`）；`/api/v1/ready`、`/api/v1/version` 200；`/docs`、`/redoc`、`/api/v1/openapi.json` 404。
- **HTTPS 与安全头**：`https://203.0.113.10:9443/` 200 标题「溯澜 NDR」；证书 `CN=sulan-ndr`，SAN 含 `203.0.113.10`、`127.0.0.1`、`localhost`、`localhost.localdomain`；响应头含 CSP（`default-src ... frame-ancestors none`）、HSTS、X-Frame-Options DENY、X-Content-Type-Options nosniff、Referrer-Policy no-referrer；HTML `Cache-Control: no-cache`，`/assets/*` 为 `immutable` 且 JS/CSS 哈希与构建一致。
- **firewalld**：原 inactive/disabled，T72 启用（running/enabled），`public` zone 增加 `9443/tcp`、`5514/udp`、`5514/tcp` 并 reload；`ssh` 服务保留；采集口无 IP 未入 zone。公网安全组/边界路由器未在主机内可验证（外部独立网络路径需网络管理员确认）。
- **管理员与数据保护**：`admin`（id=1，role=admin，is_active=1，`must_change_password=0`）密码散列摘要升级/升级前后一致（仅摘要比对，未读取/输出口令）；不修改既有管理员口令；验收使用临时管理员 `t72_verify`（id=2，验收后删除并清理 refresh_tokens/ws_tickets/api_tokens，保留审计；`admin` 密码哈希摘要 `[已脱敏]` 为 PBKDF2 哈希的 SHA-256，非明文/不可逆推）。
- **配置**：`ndr.env` 权限 600 root:root（systemd 以 root 读取 EnvironmentFile，服务用户仍为 `ndr`），`NDR_EDITION=release`，无无效初始口令键；`current/LICENSE` SHA-256 `fab3dd6b…638e85` 与 MPL-2.0 一致；安装目录 pyc/`__pycache__` 计数 0、无旧品牌；`install.json` 的 release `1.0.0-20261216-034243`、build 最终值与 `/version` 一致。

### 5.1 系统内离线升级（控制台真实流程）

- 管理员通过浏览器登录 https://203.0.113.10:9443/ 打开「系统升级」页：支持状态、当前版本/构建/edition/架构、limits 正常返回；上传正式 `sulan-ndr-1.0.0-offline-all.zip` 并匹配 SHA-256（从 `SHA256SUMS` 读取/粘贴）；提交触发 428 与确认令牌申请，确认弹窗显示文件名/短 SHA/影响说明；点击「确认升级」后真实作业进入队列。
- 作业状态依次经过 `queued → validating → upgrading → restarting → succeeded`；服务重启期间页面显示「服务正在重启，等待恢复后继续…」并自动恢复轮询；升级完成后页面显示成功结果、目标/原版本与刷新入口。最终构建跨构建升级证据见第 5.2 节。

### 5.2 最终构建实机复验回填

- 对象：主机由 build `1.0.0.20261216031945.nogit`（release `1.0.0-20261216-032538`）经浏览器 `/system/upgrade` 上传 T72 最终 `releases/sulan-ndr-1.0.0-offline-all.zip`（82,106,884 B，SHA-256 `d71c0713f11602673642947c96fe3eebceee659858726f1e1ec7e82df6ea6f08`）升级到最终 build `1.0.0.20261216033959.nogit`；上传前远端 `sha256sum -c --ignore-missing SHA256SUMS` 通过；使用临时管理员 `t72_verify`。
- 浏览器真实流程（Playwright/Chromium，1920×1080）：选择 ZIP 后页面计算 SHA-256 与期望值一致（`upgrade-sha-match`），提交先收到 428 审计 `confirmation_rejected` 并自动申请确认令牌（`confirm.use` success），确认弹窗（标题「确认执行离线整机升级？」、令牌有效）点击「确认升级」；作业 `upg-20261216-034238-56214aaa9392` 由 `t72_verify` 提交，进度观察：18.9s `排队等待/阶段：queued` → 21.1s `升级中/阶段：upgrading` → 重启横幅出现 → 62.2s `服务重启中/阶段：restarting` → **64.3s `succeeded`**（成功页 + 刷新 + 关于页 build 最终值）。升级窗口内预期 428 与重启期间 `ERR_CONNECTION_REFUSED`（轮询/ws-ticket/告警/播报队列共 12 次 requestfailed、13 条预期 console error），`pageerror=0`，恢复后无错误、无重连横幅。
- 升级结果：`/opt/sulan-ndr/install.json` release `1.0.0-20261216-034243`、`updated_at 2026-12-16T03:43:11Z`、`previous_build 1.0.0.20261216031945.nogit`、`previous_release_dir /opt/sulan-ndr/releases/1.0.0-20261216-032538`；备份 `backups/pre_upgrade_1.0.0_20261216-034243.tar.gz`；旧 release 保留；服务重启后 `systemctl is-active/enabled` = active/enabled；`/api/v1/version` = build `1.0.0.20261216033959.nogit`、name `Sulan NDR`、edition `release`；`doctor` **PASS=22 / WARN=0 / FAIL=0**；health capture live `enp2s0f1` ready/receiving（recent_packets=70）、websocket `websockets 15.0.1`；`/opt/sulan-ndr/current/LICENSE` SHA-256 一致；升级日志尾部记录数据/证书/管理员保持不变及备份路径。
- 审计（`audit_logs` 检查时计数 1131）：`system.offline_upgrade.submit` success id 1118（目标 build 最终值、SHA `d71c0713…`，较早的 denied id 1115 为 428 确认前拦截）、`confirm.use` success id 1117、`system.offline_upgrade.completed` id 1120 outcome=success（current_build 仍为升级前的 `1.0.0.20261216031945.nogit`、目标/备份名一致）；confirm token id 脱敏为 `***`。
- 清理与保护：`/opt/sulan-ndr/upgrade/files` 与 `queue` 为空（临时上传 ZIP 已清理）；`admin` 密码哈希摘要仍为 `[已脱敏]`、字段 `(1,admin,admin,1,0)` 未变；临时管理员 `t72_verify` 在验收完成后删除并清理其 refresh_tokens/ws_tickets/api_tokens（审计保留）；删除试运行旧备份/旧 release/旧 jobs，保留最终 release `1.0.0-20261216-034243`、前一 release `1.0.0-20261216-032538`、最终升级前备份与最终 job JSON。
- 截图（`output/capture/t72-*.png` 共 42 个唯一文件）：升级流程 12 张（`t72-01-upgrade-before`、`02-file-selected`、`03-sha-match`、`04-confirm-dialog`、`05-progress-01..03`、`06-restart-banner`、`07-result-succeeded`、`08-log-tail`、`09-about-after`、`10-upgrade-after`）+ 全量 UI 31 次截图（去重后 30 个文件，`t72-dashboard-1920.png` 在视口矩阵阶段同名覆盖；覆盖登录/总览/门控/升级源/IOC/采集/部署指南/2FA/静默时段/语音/大屏/关于/升级不支持与支持/3 视口/4 主题）。注：`t72-07-result-succeeded.png` 捕获于服务刚重启成功的瞬态，顶栏短暂显示重连中，页面刷新后恢复（随后独立 UI E2E 的 `no_reconnect_banner` 通过）。

## 6. 新功能实机验收（T67–T80 + T72）

- **环境门控**：`GET /api/v1/system/info` 返回 `edition=release`、`features.demo_mode=false`、`demo_features=false`、`real_capture=true`、`simulated_capture=false`、`live_response=false`、`host_ops=false`、`offline_signature_upgrade=true`、`offline_upgrade=true`、`env_gates.response_live_enabled/host_ops_enabled` 均为 `env_enabled=false`、`setting_value=false`、`effective=false`；设置页 `/system?tab=settings&category=response|host` 显示锁定引导（`settings-env-gate-guide-response_live_enabled` / `..._host_ops_enabled`）与说明，受门控项锁定不进入保存草稿；直接 `PUT /api/v1/system/settings` 开启 `response.live_enabled` 返回 409 `LIVE_MODE_DISABLED`、开启 `host.ops_enabled` 返回 409 `HOST_OPS_DISABLED`，`error.details` 含 `reason=env_disabled`、`env_name`、`env_enabled=false`、`setting_key`、`setting_value/effective=false`、`required_for`、`how_to_enable`；普通设置保存不受影响。
- **内置升级源**：`GET /api/v1/signatures/status` 显示内置源 2 条（ET Open `et_open_ips`、URLhaus `urlhaus_domains_av`）与当前激活特征库（IPS 内置 105 条、AV 内置 53 条）；页面内置标签、无删除按钮、编辑核心字段锁定（`source-builtin-lock-note`）、测试 URLhaus 连接正常。实机真实公网验收（最终构建上复测）：`POST /signatures/upgrade-sources/1/test` 200（HTTP 200、latency 19122 ms、2000 条 ips 规则、版本 `etopen-d8605764ed0c0406`、SHA `f1716063…`）；随后 `POST /signatures/packages/4/rollback` 回滚到 `1.0.0-builtin`（history id 6，03:47:05Z），再 `POST /signatures/upgrade/run` `{kind:"ips",source_id:1}` 202→真实下载/转换/激活成功（history id 7，03:47:26Z，from `1.0.0-builtin` to `etopen-d8605764ed0c0406`，package id 5，2000 规则，约 20s）；升级前另有 history id 3 由 admin 在上一构建安装同一 ET Open 包并保留至最终构建（id 4）。升级历史可由 UI/API 查看。
- **IOC 订阅源**：`/intel?tab=feeds` 3 个内置源卡片（1 ShadowWhisperer、2 Phishing.Database、3 Emerging Threats）带内置徽标、无删除按钮、「内置源不可删除」；开关/自动同步/测试/立即同步；Emerging Threats 真实测试 HTTP 200、解析 1787 条唯一 IOC（最终构建实测 1156 ms）；大型/慢源不逐一触发真实同步。
- **release 隐藏演示**：`/system/info` `demo_mode=false`；采集任务弹窗 `#ct-mode` 仅 `live`/`replay`、无 `demo` 选项；演示节点/演示日志源/沙箱模拟/GeoIP 演示入口均不可见；后端演示任务/演示种子路径以 `DEMO_DISABLED`/403 或不存在响应拒绝（测试覆盖）。
- **AI/2FA/静默时段/语音/探针/大屏/主题/WS**：AI 无远程 provider 时 `degraded=true`、本地规则引擎可用、`is_fallback=true` 展示；2FA 状态 available、可开启/关闭流程正常；静默时段抽屉展示与持久化；本地语音面板/音色/语速/音量与无服务端 TTS；探针部署指南展示 `.zip` 包名与 `python3 -m zipfile -e` 命令，与 `/distributed/probe-deploy-info` 一致；实时大屏各路由无错误；总览实时通道 WebSocket 连接成功（1 个连接，`websockets 15.0.1`）、无重连横幅；4 主题应用并刷新持久化。
- **UI E2E**：Playwright（Python playwright + Chromium headless）在最终构建主机执行 `t72_ui_full.py`：**checks=38, failed=0, screens=31**；1366/1440/1920 三视口无横向溢出；`console_errors=0`、`page_errors=0`；WebSocket 连接成功（`websocket_connected`）、无重连横幅；设置项门控锁定、特征库内置源（2 条、删除按钮 0、锁定字段 7、URLhaus 连接正常）、IOC 3 个内置卡片（0 删除按钮、Emerging Threats 解析 1787 条）、采集弹窗仅 `live/replay`、升级页支持状态真实、不支持状态路由拦截模拟均通过；截图见 `output/capture/t72-*.png`（详见 `docs/UI_QA.md` §19）。

## 7. 清理与卫生

- 主机：删除临时验收管理员 `t72_verify` 及其 `refresh_tokens`/`ws_tickets`/`api_tokens`（保留审计日志）；删除验收上传 `/tmp/t72_*` 临时包与解压目录、临时脚本/日志；清理试运行作业/备份，保留最终升级证据、升级前备份与最终/前一 release；未修改 `admin` 口令与 `must_change_password=0`；`users` 最终仅剩 `admin`；`/tmp` 无临时包残留；主机与安装目录零 pyc、零旧品牌；`ndrctl doctor` 全通过。
- 本地：清理 `<临时目录>/t72_*`（脚本/日志/旧 JSON/旧截图）与 `src/deploy/tests/.t72_*`；删除旧试验截图前缀（`t72-a-*`、`t72-b-*`、`t72-final-*`、`t72-gtest-*`、`t72up-pre-*`、`t72h*`），仅保留最终 `output/capture/t72-*.png`；仓库 `src/` 下 `__pycache__`/`*.pyc` = 0；保留 `releases/` 五 ZIP 与 `SHA256SUMS`；未动其他成员证据；临时 SSH/SFTP helper 已删除。

## 8. 未验证边界（必须知悉）

- 未在真实 Docker 守护进程构建/运行（Dockerfile/compose 为静态与脚本参数断言）；未在真实 aarch64 硬件运行（仅强制架构选择/安装模拟）；Windows 符号链接条目测试仅按平台允许项运行。
- 未验证：真实第三方 IM/邮件（企业微信/飞书/钉钉/SMTP）投递、真实防火墙 live 外呼与设备联调、真实远程 AI 服务（T55 本机 mock 调用链 + T72 本地降级）、公网 GeoIP 升级源下载（内置离线库可用；DB-IP HEAD 可达未下载）、公网在线 pip 安装（安装机 pypi 超时；镜像可用但 T72 用离线包）。
- 特征库/IOC：ET Open 真实公网升级/回滚已验证；其余外部 IOC 源（大型列表）及「同步全部」真实入库未逐一验证；URLhaus 仅真实测试连接。
- 全页面逐项 CRUD/表单自动化未全覆盖（T72 覆盖登录/升级页/设置门控/升级源/IOC/采集弹窗/2FA/静默时段/主题/大屏/关于等 38 项检查）；多探针并发/断网续传/真实 AF_PACKET 长时间稳定性未验证（单探针历史 T55 验证）；真实 systemd path 直接触发（不经控制台）与跨大版本直接升级未单独验证。
- 公网安全组/上游网络策略非主机内可验证项，9443 可达性由实际外部连接确认，主机 firewalld 已放通；外部证书（CA 签发）替换未在本次执行（使用自签 CN=sulan-ndr）；生产建议替换 CA 证书。

## 9. 历史摘要（T75/T55 时点，已非当前门禁数字）

- **T75（2026-12-16 早）**：部署侧新增系统内离线升级 root 助手 `deploy/offline_upgrade_helper.py`、systemd path/service 单元、T74 后端队列 API；构建 `1.0.0.20261216003137.nogit`，verify 19 段 PASS=661（helper 自测 109）、probe 145、定向 pytest 136；仅本地隔离验证，未部署主机。
- **T64/T66（2026-12-15）**：发布切换为五 ZIP + SHA256SUMS（顶层 LICENSE MPL-2.0，16,726 B / 373 行），安装器与探针同步 LICENSE/edition；T66 增加在线 pip 进度显示（verify 第 17 节 75 条断言，PASS=493）；旧实验主机 `192.0.2.138` 已取消。
- **T43/T44/T55（2026-12-15）**：曾修复生产 WebSocket 缺失（`websockets 15.0.1` 加入 lock/wheelhouse 与第 16 节真实 WS 探针）；最终在旧主机完成真实部署/升级、探针安装上报与基础/新功能验收（详见项目历史文档与 `docs/UI_QA.md` §12）；该主机不再作为当前证据。

## 10. 复现步骤

```bash
# 本地发布与验证（源码仓 src/）
cd src
bash deploy/wheelhouse/verify_wheelhouse.py --requirements backend/requirements.lock --lock backend/requirements.lock --no-write
bash deploy/tests/verify_deploy.sh --bundle ../releases/sulan-ndr-1.0.0-offline-all.zip
PROBE_TEST_PACKAGE=../releases/sulan-probe-1.0.0-linux-x86_64.zip bash deploy/tests/verify_probe_install.sh
# 真实主机（openEuler 24.03 x86_64）
# 1) 上传 releases/sulan-ndr-1.0.0-offline-all.zip 与 SHA256SUMS 并校验
sha256sum -c --ignore-missing SHA256SUMS
python3 -m zipfile -e sulan-ndr-1.0.0-offline-all.zip unpack
cd unpack/sulan-ndr-1.0.0 && sudo bash install.sh upgrade --bundle /tmp/.../sulan-ndr-1.0.0-offline-all.zip --yes
# 2) 系统内升级：管理员登录 https://<host>:9443/ → 系统升级页上传 ZIP+SHA256 → 二次确认 → 查看进度/成功
# 3) 核验
sudo ndrctl doctor; curl -k https://127.0.0.1:9443/api/v1/version; sudo firewall-cmd --list-ports
```
