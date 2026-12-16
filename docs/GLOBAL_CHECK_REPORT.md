# 溯澜 NDR（Sulan NDR）全局检查与验证报告（T40）

> 任务：T40 全局检查、修复与实际验证（在 T34–T39 完成后对全系统做「实际检查 + 修复 + 复验」）。
> 说明：本报告为 T40 新增文档，按队长决定使用新品牌「溯澜 NDR / Sulan NDR」；既有文件中的「溯澜 / Sulan」字样将在 T42 统一更名，本报告不对历史名称做全局替换。

## 1. 元信息

| 项 | 值 |
|---|---|
| 检查日期 | 2026-12-15（09:00–09:45，Asia/Shanghai） |
| 代码目录 | `D:\流量分析追踪威胁检测系统开发`（工作区，无 git 元数据） |
| 运行环境 | Windows 11（NT 10.0.26300，隔离临时目录）；Python 3.14.3；Node v24.13.0；SQLite |
| 隔离数据 | 临时数据目录 `%TEMP%\ndr_t40_runtime`（已删除），不含任何生产/真实数据；测试结束后管理员与临时用户随数据目录一并删除 |
| 临时服务 | 后端 uvicorn `127.0.0.1:18940`；本地 mock 源 HTTP `127.0.0.1:18941`（GeoIP 数据集与 IPS 特征包），仅监听回环、检查后已停止 |
| 前端/浏览器 | Chromium（headless，1280×800），`frontend/dist` 由当前源码 `npm run build` 重建 |
| 未使用 | 未连接真实防火墙、真实 AI 服务、真实 IM/SMTP、公网 DB-IP 源或公网特征库；未生成 EICAR/病毒样本；未修改生产数据 |

## 2. 结果总览

| 检查项 | 结果 | 证据摘要 |
|---|---|---|
| HTTP 实际功能验证（101 项） | **101 passed / 0 failed** | 真实启动当前源码 uvicorn（隔离数据种子 + 隔离端口），httpx 逐项断言：认证/验证码/2FA/GeoIP/特征库/六家防火墙/核心业务/主机监控/审计/版本，见 §3 |
| 浏览器 UI 走查 | **通过**（含 2FA 全流程） | 登录页验证码出现/报错/刷新/正确登录；2FA 启用→验证码→恢复码→停用；/login 第二步动态码与恢复码；25 条路由标题/无报错/无溢出；截图 `output/capture/t40-system.png`，见 §3.5–3.6 |
| GeoIP 内置离线库 | **通过** | 内置库 `2026-12`、711,225 条；8.8.8.8→US（39.5,-99.06）、1.1.1.1→AU（-25.56,134.38）、114.114.114.114/223.5.5.5→CN；见 §3.1 |
| GeoIP 本地源联网升级/回滚 | **通过**（本地隔离 HTTP 源，非公网） | 两次升级（JP/DE → FR）与回滚（恢复 JP/DE）成功；无上一版时 409 `no_previous`；见 §3.1 |
| 特征库内置与联网升级 | **通过**（本地隔离 HTTP 源，非公网） | 内置 IPS 105 条 / AV 53 条 active；无源时 422 `no_upgrade_source` 不伪造成功；本地源 test→run→激活 `1.0.0-t40-local`（sid 199001 可见）→恢复内置 `1.0.0-builtin`；见 §3.2 |
| 登录验证码 + TOTP 2FA | **通过**（HTTP + 浏览器） | 3 次错密强制验证码、错码不计数、未知用户同计、成功清零；2FA setup/enable/第二步/恢复码一次性/防重放/重生成/停用/管理员重置全部通过；见 §3.3 |
| 六家国产防火墙 | **通过**（模拟路径） | h3c/huawei_usg/dbappsecurity/hillstone/sangfor_af/qianxin 在 vendors 与 UI 可见；模拟设备创建/测试/封禁（dry_run 与审批）与审计通过；live 门控 409、受保护目标 400；未向真实设备发送请求；见 §3.4 |
| 主机监控（T28） | **通过** | `GET /system/host/metrics` 200，含 cpu/memory/disks/disk_io/network/processes/sensors；`/system/host` 页面展示真实 Windows 主机指标；见 §3.6 |
| 安全整改回归（T30–T32） | **通过** | 旧固定口令 401；SSRF 127.1 → 422；live 防火墙 → 409 `LIVE_MODE_DISABLED`；受保护目标 → 400 `TARGET_BLOCKED`；WS `?token=` 4401、一次性 ws-ticket；既有安全测试见 §4 |
| 后端全量 pytest | **781 passed, 27 deselected, 0 failed / 0 error / 0 skipped** | 817.19s（13:37），`PYTEST_EXIT=0`；见 §4.1 |
| 前端门禁 | **通过** | `tsc --noEmit` 退出 0；`vitest run` 17 文件 / 163 测试通过（9.17s）；`npm run build` 退出 0（built in 9.08s） |
| 全链路冒烟 `scripts/smoke_backend.py` | **88 passed / 0 failed（88 checks）** | 退出码 0，39.9s；`docs/SMOKE.md` 已按本次实测刷新（UTC 2026-12-15T01:36:07Z）；见 §4.2 |
| 部署脚本 `deploy/tests/verify_deploy.sh` | **本轮未重跑（由 T41 统一重建后复验）** | T40 未改部署脚本；现有 `dist/*.tar.gz` 与 `frontend/dist` 为 03:03 构建，早于 T34–T40 的源码改动（含 T35 的 `deploy/migrate.py`），不能用旧包绿灯代表当前源码，见 §6 |

## 3. 逐项实际验证

### 3.1 GeoIP 内置离线库与联网升级（T34）

**命令/方法**：临时数据目录以 `NDR_SEED_DEMO=true` 启动真实 uvicorn（种子含演示 GeoIP 段与初始化），通过 `/api/v1` 接口查询与操作；升级源使用本机 `127.0.0.1:18941` 提供的 gzip CSV（sha256 预置），不访问公网。

**内置库实测结果**：

| 查询 IP | 结果 | 说明 |
|---|---|---|
| `8.8.8.8` | US，`United States of America`，lat 39.5 / lon -99.06，`source=builtin`，`city=null` | 国家质心近似，符合内置库精度声明 |
| `1.1.1.1` | AU，`Australia`，lat -25.56 / lon 134.38，`source=builtin` | 数据来自 DB-IP 2026-12（非按常识地理位置编造） |
| `114.114.114.114`、`223.5.5.5` | CN，`source=builtin` | 国内公共 DNS 返回真实国家 |
| `198.18.10.10`、`198.19.20.5`（升级前） | `matched:false`（未命中） | 用于验证升级数据集生效的非演示网段 |

- `GET /api/v1/system/geoip/status`：`builtin.version=2026-12`、`record_count=711225`，升级前 `current.source=builtin`。
- 查询优先级实测：种子演示段（`198.51.100.0/24` US、`203.0.113.0/24` NL 等 `is_demo=true` 记录）优先于升级数据集与内置库；因此升级验证改用非演示段 `198.18.10.0/24`、`198.19.20.0/24`。
- **升级 #1**：新增本地源 `t40-src1`（`geoip1.csv.gz`，`198.18.10.0/24→JP`、`198.19.20.0/24→DE`）→ `POST /system/geoip/sources/{id}/test` → `{ok:true, record_count:2}` → `POST /system/geoip/upgrade` → 200 `ok:true, updated:true`；查询 `198.18.10.10=JP`、`198.19.20.5=DE`（`source=upgrade`），`8.8.8.8` 仍为内置 US。
- **回滚边界**：首次升级后立即 `POST /system/geoip/rollback` → 409 `CONFLICT` `details.reason=no_previous`（无上一版不伪造成功）。
- **升级 #2**：新增本地源 `t40-src2`（`geoip2.csv.gz`，`198.18.10.0/24→FR`）→ 升级成功；`198.18.10.10=FR`。
- **回滚恢复**：`POST /system/geoip/rollback` → 200 `rolled_back:true`；`198.18.10.10=JP`、`198.19.20.5=DE` 恢复，`8.8.8.8` 仍为内置 US。
- 审计（`GET /audit-logs` 抽样）包含 `system.geoip.source.create`、`system.geoip.source.test`、`system.geoip.upgrade`、`system.geoip.rollback`。

**未验证**：真实公网 DB-IP 月度源下载（需外网且 T34 自动化测试明确不联网）；数据集通过 `urllib` 的 SSRF 守卫与禁重定向逻辑由 T34 既有测试覆盖，本轮未另行绕过。

### 3.2 特征库内置可用与联网升级管道（T36）

**内置**：`GET /api/v1/signatures/status` → `builtin`/active IPS `1.0.0-builtin` 105 条、AV 53 条；`GET /api/v1/signatures/packages` 可见 active 内置包。

- **无源不伪造**：无可用升级源时 `GET /signatures/status` 的升级摘要 `status=no_sources, ok=false`；`POST /signatures/upgrade/run` 返回 422 `VALIDATION_ERROR`，`details` 为数组 `[{field:"source_id", message:"未配置可用的升级源（enabled=true 的 UpgradeSource 数量为 0）", reason:"no_upgrade_source"}]`（注意 `details` 是列表，前端/脚本需按列表处理）。
- **本地源升级**：新增源 `t40-local-ips`（`http://127.0.0.1:18941/ips_package.json`，sha256 与包内规则校验一致，`upgrade.allow_http=true` 仅本隔离演示环境）→ `POST /signatures/upgrade-sources/{id}/test` 200 `ok:true`（HTTP 200，kind=ips，version=`1.0.0-t40-local`，rules=1）→ `POST /signatures/upgrade/run` 202 `{history_id}` → 轮询 `GET /signatures/upgrade-history/{id}` → `status=success`、`action=download`、`from_version=1.0.0-builtin`、`to_version=1.0.0-t40-local`。
- **生效验证**：`GET /signatures/status` → `ids.version=1.0.0-t40-local`、`source=upgrade`；包列表内置 IPS 包 `active=false`、`status=superseded`；`GET /detection/ids-rules?q=T40 local verification` 可见新规则 `sid=199001`。
- **恢复内置**：`POST /signatures/builtin/ips/restore` 200 → `ids.version=1.0.0-builtin`、IPS 105 条 active；规则列表不再命中 `sid=199001`。
- **未验证**：真实公网特征库源下载；升级源 https 校验/TLS、重定向拒绝、SSRF 由既有测试覆盖，本轮使用显式允许的本地 HTTP 源。

### 3.3 登录验证码与 TOTP 两步验证（T35）

**HTTP 路径（101 项检查中 38 项相关，全部通过）**：

- 验证码：隔离环境管理员连续 3 次错误密码 → `failed_login_count=3`，第 3 次起响应 `details.captcha_required=true`（仍统一 401 `invalid_credentials`，不含 locked/locked_until）；之后仅凭正确密码被拒 400 `CAPTCHA_REQUIRED`；`GET /auth/captcha` 返回 `{captcha_id, image_svg, expires_in:120, length:5}`；错误验证码 400 `details.reason=captcha_invalid` 且 `failed_login_count` 不变、不锁定；正确验证码 + 正确密码登录 200 `must_change_password=true`；改密后登录成功，失败计数已清零（无需验证码）。
- 旧固定演示口令 `<旧默认口令>` 登录 → 401 `invalid_credentials`（F-01 整改未回归）。
- 2FA 生命周期：`GET /auth/2fa/status` 初始未启用且不回显 secret；`POST /auth/2fa/setup` 返回 secret 与 `otpauth://` URI（issuer=`溯澜 NDR`）；错误动态码 enable → 400 `details.reason=invalid_code`；正确动态码 enable → 返回 10 个一次性恢复码且状态 `enabled`、剩余 10、不返回 secret；密码登录改为返回 `{two_factor_required:true, two_factor_token, expires_in:300, methods:["totp","recovery_code"]}` 且**不签发 access/refresh**；`two_factor_token` 访问 `/auth/me` 与业务接口（`/assets`）均 401；第二步错误码 401 `invalid_two_factor`；正确 TOTP 登录 200 签发令牌；同一 `two_factor_token`/动态码重放 401；恢复码登录 200 且剩余 9；`POST /auth/2fa/recovery-codes/regenerate` 返回新 10 码；`POST /auth/2fa/disable`（密码+恢复码）200，状态 `enabled=false`。
- 临时 analyst 用户：启用 2FA → 用恢复码登录 → 再次使用同一恢复码被拒 401 → 管理员 `POST /users/{id}/2fa/reset` 200 → 该用户登录不再要求 2FA → 重新启用 → 停用 → 正常登录。
- 审计动作（`/audit-logs` 抽样）包含 `auth.login`、`auth.2fa.setup`、`auth.2fa.enable`、`auth.2fa.login`、`auth.2fa.disable`、`auth.2fa.regenerate`、`user.reset_2fa` 等且不含 secret 明文。
- 设置：`GET /system/settings` 含 5 个新键且 `security.two_factor.issuer=溯澜 NDR`（共 54 项）。

**浏览器 UI 走查（Chromium 1280×800，隔离数据目录）**：

- `/login`：未知用户连续 3 次错密后出现图形验证码输入与 SVG 图片；输入 `00000` → 提示“验证码错误或已过期 / 已自动刷新图形验证码，请重新输入。”、图形自动换新、账号未锁定；用页面图形验证码（5×7 点阵字形解码）与正确密码成功进入 `/dashboard`。
- `/account/security`：启用两步验证 → 显示 base32 secret、otpauth URI（issuer 溯澜 NDR）与动态码输入框 → 输入当前 TOTP 成功 → 显示 10 个恢复码，需勾选“确认已保存恢复码”后才可关闭，关闭后不再显示。
- `/login` 第二步（`TWO-FACTOR AUTH 二次身份验证`）：密码通过后进入第二步页（倒计时 04:59），输入动态码登录 `/dashboard`；退出后点“使用恢复码登录”输入 `XXXXX-XXXXX` 恢复码亦成功；返回 `/account/security` 显示“恢复码剩余 9”。
- 停用：弹窗输入密码+恢复码 → “确认停用”成功，提示“两步验证已停用”，页面状态“两步验证未启用”。
- `/system/users` 页面存在“重置两步验证”按钮（管理员对他人；对应 API 已在 HTTP 验证中通过）。
- 明文验证码、TOTP secret、恢复码仅用于本次隔离验证，未写入本报告或仓库，测试数据随临时目录清理。

### 3.4 六家国产防火墙与响应模拟（T37/T11）

- `GET /api/v1/response/vendors` 含 `h3c`（华三 H3C SecPath）、`huawei_usg`（华为 USG）、`dbappsecurity`（安恒信息·明御防火墙）、`hillstone`（山石网科）、`sangfor_af`（深信服 NGAF/AF）、`qianxin`（奇安信网神），均带 `supported_actions`、`preset_version=2026.12`、`verified_on_device=false` 等能力元数据；响应处置页 `/response` 可正常渲染（见 §3.6）。
- 创建模拟设备 `t40-h3c-sim`（vendor=h3c）201 `is_simulated=true`；`POST /response/firewalls/{id}/test` 200 `{ok:true, status:"simulated", simulated:true, message:"模拟模式：未向真实设备发送网络请求（未验证真实连通性）"}`。
- `dry_run:true` 的 `block_ip` 动作 201 `status=success`、`is_simulated=true`、`result.executed=false`、`result.simulated=true`；非 dry_run 动作 201 `status=pending_approval` → 管理员 approve 200 `status=success`、`executed=false`（模拟，不伪造真实执行）。
- 受保护目标 `127.0.0.1` → 400 `TARGET_BLOCKED` `details.reason=protected_target`；`mode=live` 设备创建设置 `response.live_enabled=true` 但环境变量未开 → 409 `LIVE_MODE_DISABLED` `details.reason=live_disabled`（live 门控不可绕过）。
- 动作与审批记录写入审计；未向任何真实防火墙发起网络请求。**未验证**：真实设备 live 下发（REST/Webhook/SSH 模板）与 `verified_on_device` 仍为 false。

### 3.5 其余核心业务回归（HTTP 101 项内）

- 认证与 RBAC：管理员首次登录强制改密、改密后旧 access 失效语义由既有测试覆盖；临时 analyst 用户创建/登录。
- 种子基线（真实回放/域逻辑生成）：资产 14、流 34、告警 21、事件 1、攻击链节点 13、还原文件、日志条目录 10、探针节点 1、广播、通知渠道 2、AI 洞察 1；检测引擎 6 个、行为分析检测器 13 个、日志 10 条、广播等数量检查通过。
- 6 个看板接口（overview/traffic/threats/topology/geo/attack-chains）均 200；`GET /search?scope=all` 返回 7 组结果。
- AI：未配置 provider 时 `GET /ai/status` 为 `degraded=true, mode=fallback, default_provider=null`；种子洞察 `is_fallback=true`（本地降级，不 5xx）。
- 主机监控：`GET /system/host/metrics` 200，返回键 `[collected_at, sample_interval_seconds, host, cpu, memory, disks, disk_io, network, processes, sensors]`；主机名等为当前运行机真实信息。
- 服务管理：`GET /system/services` 200；`GET /version` 200（名称字段仍为旧品牌，T42 更名，其余版本/构建字段正常）。
- 审计：`/audit-logs` 含登录、2FA、GeoIP、特征库升级/恢复、响应动作创建/审批等动作。

### 3.6 页面与交互巡检

- 巡检 25 条路由：`/dashboard`、`/screen/overview`、`/screen/topology`、`/screen/geo`、`/screen/attack-chain`、`/capture`、`/detection`、`/events`、`/alerts`、`/search`、`/intel`、`/ai`、`/reports`、`/response`、`/notifications`、`/logs`、`/distributed`、`/network`、`/system/host`、`/system`、`/system/users`、`/system/audit`、`/about`、`/assets`、`/account/security`。均能渲染对应标题/h1，未见 `[role=alert]` 错误、横向溢出或 `undefined`/`NaN` 文本；`/screen/attack-chain` 需约 4s 完成数据加载后正常显示（标题“攻击链”，含 SVG 节点与事件列表）。
- `/system` 页 4 个页签：系统设置/服务管理/主机监控/GeoIP 管理；设置分类含站点与品牌、安全与会话、…、特征库；`/detection?tab=upgrade` 显示 IPS/AV 特征库升级面板。
- **观察项（非缺陷，未复现）**：一次快速连续整页导航叠加手工 WS 探测后，界面曾出现“实时连接已断开，正在重连…”横幅，`/health` 的 `components.websocket.connections=5`（`backend/app/core/ws.py:48` `MAX_CONNECTIONS_PER_USER=5`，连接上限关闭码 1013）；等待与重新加载后恢复为 1 个连接，随后连续 4 次整页刷新仍稳定为 1 且无横幅。按单标签页正常行为与观察项记录，未修改代码。
- 截图：`output/capture/t40-system.png`（1280×800，sha256 `2f8b9de3067bbc3e016913256fc4be807d084f77e34d94d9f6e22e29c51b9c4d`）。画面为深色界面、系统设置页、“演示模式 · 数据为合成/模拟”横幅；侧栏与顶栏品牌当时仍为旧名（T42 处理）。

## 4. 测试门禁结果

### 4.1 后端全量 pytest

**命令**（`backend/`，`PYTHONUTF8=1`）：`python -m pytest tests -o addopts='' -q -p no:warnings --basetemp=%TEMP%/ndr_t40_bt_full2`。

- **修复前首轮**（09:08 结束）：`2 failed, 779 passed, 27 deselected in 921.62s`——失败为 G-01（`test_geo_demo_db_and_lan`）与 G-03（`test_capture_replay_to_incident_chain_and_forensics`），定位与修复见 §5。
- **修复后最终轮**（09:22:17 启动）：`781 passed, 27 deselected in 817.19s (0:13:37)`，**0 failed / 0 error / 0 skipped**，日志末行 `PYTEST_EXIT=0`（Python 直接写文件得到的退出标记）。新增 2 条通过来自修复后的两处测试/断言更新（无 skip/xfail/删除测试）。
- `27 deselected` 是 `backend/tests/domains/conftest.py` 对 `tests/domains/test_distributed.py` 兼容包装器的去重（其收集项与 `tests/distributed/*` 同源），属于 T27 既有设计；`tests/distributed` 的 27 项只在正式节点运行一次。
- 本轮清理了 `--basetemp` 目录与临时日志；测试结束后的 `%TEMP%` 无本次新增 `ndr_test_*` 残留（详见 §8 清理记录）。

### 4.2 全链路冒烟 `scripts/smoke_backend.py`

**命令**：`python scripts/smoke_backend.py`（自动创建隔离临时数据目录与空闲端口，启动真实 uvicorn；先 `seed_demo.py --reset` 并验证重复执行幂等，再逐项校验 88 项核心 API，包括登录/首次改密、资产、采集回放与解析、告警/事件/攻击链、检索与 PCAP 切片、情报与静态沙箱、检测/分析器、日志、分布式探针协议、6 个看板、AI 降级、模拟响应与审批/回滚、通知/播报、系统/网络/主机/审计）。

- 结果：**88 passed, 0 failed / 88 checks，39.9s，退出码 0**；报告已写入并覆盖 `docs/SMOKE.md`（生成时间 UTC `2026-12-15T01:36:07Z`，检查总数 88、通过 88）。
- 冒烟使用全新临时数据目录与随机端口，未触碰 `data/` 运行时数据；结束后临时目录已清理。

### 4.3 前端门禁

- `frontend/node_modules/.bin/tsc.cmd --noEmit` → 退出码 0（无类型错误）。
- `frontend/node_modules/.bin/vitest.cmd run` → **Test Files 17 passed (17)、Tests 163 passed (163)**，9.17s。
- `npm.cmd run build` → 退出码 0（built in 9.08s；仅有既有的 ECharts/大 chunk 体积提示，无错误）；`frontend/dist` 已由当前源码重建（T40 改动，T41 统一重建发布包时再次生成并注入版本 meta）。
- 本轮未改前端源码；上述重建仅为验证构建产物与当前源码一致。

### 4.4 自动化定向回归（安全与整改项）

- 既有安全测试 `tests/security`（T32 新增 57 项）覆盖 SSRF（AI/通知/intel/响应/升级源）、WS 票据与 scopes、登录统一错误、XFF、CSV 公式注入、正则 ReDoS、安全响应头、审计等；T40 未弱化或跳过任何测试。
- 既有 F-01 回归 `backend/tests/integration/test_initial_password.py`（2 项，此前 T20 实测通过）：无环境变量时生成随机初始口令文件（POSIX 0600）、旧固定口令拒绝、首登强制改密、改密后删除文件；本轮 HTTP 脚本再次确认旧固定口令 401。
- T30–T32 的整改进展与残余风险见 `docs/SECURITY_REPORT.md`；本报告 §5/§6 仅列 T40 复验与新增发现。

## 5. 本轮发现与修复

| ID | 严重度 | 发现 | 根因 | 修复 | 验证 |
|---|---|---|---|---|---|
| G-01 | 低（测试过期） | `tests/soc/test_dashboards.py::test_geo_demo_db_and_lan` 在全量运行失败：期望 8.8.8.8 未命中（`geo_source=demo_seed`、`degraded=true`），实际 `db`/`false` | T34 新增内置 GeoIP 库后 8.8.8.8 已有真实国家级解析，但该测试未随 T34 更新（`docs/CONTRACT_CHANGES.md` T34 行未列出测试更新） | 更新断言到 T34 新语义：8.8.8.8→US/`United States of America`/lat 39.5 lon -99.06（city null，`source=builtin`），`geo_source="db"`、`degraded=false`；US 合计 1800 字节/3 流；手工记录覆盖后 city=Mountain View 且合计不变（`backend/tests/soc/test_dashboards.py:409` 起）。未放宽任何断言 | 定向 2 项通过；全量复跑见 §4.1 |
| G-02 | 中（真实产品缺陷） | 地理态势 `countries` 对同一国家出现重复桶：演示 GeoIP 记录名 `United States` 与内置库名 `United States of America` 被当成两个国家名聚合，导致同国家多行、单行字节/流数偏小 | `backend/app/domains/dashboards/service.py` 原本以 `(country_code, country_name)` 为聚合键 | 改为按 `country_code` 单桶聚合，显示名取按流量降序遍历时首先出现的名称（`backend/app/domains/dashboards/service.py:1255-1274`）；测试断言 `len(countries)==2`、US 名称与 bytes=1800/flows=3（`backend/tests/soc/test_dashboards.py:442`） | `test_geo_demo_db_and_lan` 通过；见 §4.1 |
| G-03 | 低（测试竞态） | `tests/integration/test_full_chain.py::test_capture_replay_to_incident_chain_and_forensics` 全量运行时偶发失败：自定义关联规则 `run` 返回 `incidents_created=0` | 内置关联规则启用时，`incidents/service.py:1859 handle_alert_event` 在 `alert.created` 事件异步用内置规则先行建事件，自定义规则手动运行时告警已被占用（全量负载下事件线程更易抢先；单独运行常通过） | 测试在回放前禁用 `is_builtin=True` 的关联规则并提交，自定义规则以 `enabled:false` 创建后手动 `POST .../run`（`backend/tests/integration/test_full_chain.py:66-73,101`）；断言 `incidents_created>=1 and alerts_linked>=2` 保持不变，且不再依赖事件线程时序 | 定向测试连同 G-02 共 2 passed（18.81s）；见 §4.1 |

**文档/代码一致性修正（非缺陷）**：

- `docs/API.md` §17.4：补齐 T34 新增 GeoIP 端点（`status`、`config`、`sources` CRUD、`sources/{id}/test`、`upgrade`、`rollback`）及 `lookup` 的 `builtin/upgrade/manual/demo` 优先级与内置库精度说明（`docs/API.md:976` 起）。
- `README.md`：R7 补充六家国产防火墙内置预设与 `verified_on_device=false`；R16 补充登录图形验证码与 TOTP 2FA；§13 更新已验证边界（T33 真实 openEuler 已验，删除过时的“T21 仅隔离模拟”表述）并补充 T40 新验证边界与内存态安全限制（`README.md:40,49,415-417`）。
- `docs/CONTRACT_CHANGES.md`：追加 architect (t40) 记录。

## 6. 部署脚本、发布产物与版本一致性

- 版本一致：`VERSION=1.0.0`、`backend/app/__init__.py` `__version__="1.0.0"`、`frontend/package.json` 1.0.0、`frontend/src/lib/version.ts` 1.0.0。
- T40 未修改 `install.sh`、`deploy/**`、`scripts/build-release.sh`、`deploy/tests/verify_deploy.sh`；这些文件与 T33 实机验证时的状态一致。
- **发布产物已过期（必须在 T41 重建）**：`dist/sulan-ndr-1.0.0-*.tar.gz`（03:03）与 T21 的包均早于 T34–T40 的源码改动：T34 GeoIP 内置库/升级、T35 登录验证码/2FA、`deploy/migrate.py` 新增 users 5 列、T36/T37 特征库/防火墙能力、T38/T39 前端，以及 T40 的 `dashboards/service.py` 修复与 `frontend/dist` 重建。因此本轮没有用旧离线包重跑 `verify_deploy.sh`（旧绿灯不代表当前源码），也未重新打包。
- T41 必须：按当前源码重建前端 dist（并注入版本 meta）与三架构离线包 → 核对包载荷（含 `backend/app/domains/system/data/geoip_builtin.csv.gz`/`geoip_countries.json`、`deploy/migrate.py`、新 tests 等）→ 以新包运行 `deploy/tests/verify_deploy.sh`（15 节，预期 PASS 计数按需更新）→ 重新实机/升级验证。T42 统一完成「溯澜 NDR / Sulan NDR」品牌更名（当前 `/version` 的 name、README 标题、侧栏品牌等仍为旧名）。

## 7. 未验证边界与残余风险（T40 视角）

- 所有联网型能力本轮均使用**本地回环隔离 mock 源**验证管道：GeoIP 数据集升级/回滚、IPS 特征包升级；未验证真实公网 DB-IP 月度源与公网特征库源的可达性/数据变化/https 证书链。
- 六家国产防火墙仅验证模拟设备与模拟动作（`simulated/executed=false`），`verified_on_device=false`；未连接真实防火墙，live 门控开启后的真实下发未验证。
- 浏览器验证在 Windows 本机 `http://127.0.0.1` 下的 Chromium headless 完成；未做 nginx HTTPS 9443 反代下的登录后浏览器端到端走查（T33 在真实 openEuler 上验证了 HTTPS 响应头与 API，本轮未重复）。
- 未验证：真实 Docker 守护进程、真实 aarch64、真实 Linux 旁路抓包、真实远程 AI、真实 IM/SMTP 投递；T33 已验真实 openEuler 24.03（x86_64）原生 systemd 安装、systemd 启停、TLS、firewalld、主机监控接口与初始口令流程。
- 既有残余风险（见 `README.md` §13 与 `docs/SECURITY_REPORT.md` §5）：前端令牌在 `localStorage`（CSP 缓解）；Dockerfile root；审计与业务同 savepoint；登录/验证码/2FA 状态为单进程内存；`requirements.lock` 无 hash；探针 `--token` 兼容参数。
- 观察项：WS 每用户连接上限 5（`core/ws.py`），快速多次整页导航叠加手工连接时可能短暂触顶并显示重连横幅，单标签页正常运行稳定；未作为缺陷修改。

## 8. 复现方式（不涉及任何口令/密钥）

```powershell
# 后端全量测试（用可写临时 basetemp，结束后清理；不得跳过/弱化测试）
cd backend
python -m pytest tests -o addopts='' -q -p no:warnings --basetemp=$env:TEMP/ndr_t40_bt_full2

# 全链路冒烟（自动创建隔离临时数据/端口，并写 docs/SMOKE.md）
python scripts/smoke_backend.py

# 演示种子（默认隔离 data/ 或 --data-dir；--reset 重建）
python scripts/seed_demo.py --data-dir <临时目录> --reset --json

# 前端三门
cd frontend
./node_modules/.bin/tsc --noEmit
./node_modules/.bin/vitest run
npm run build
```

HTTP 101 项与浏览器走查使用当时启动的隔离后端/本地 mock 源完成，相关临时脚本、日志、临时数据目录、临时用户与进程已在检查结束后清理；报告中不保留任何口令、TOTP secret、恢复码或验证码答案。
