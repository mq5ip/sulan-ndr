# 溯澜 NDR 环境与交付审计报告（T46 / 只读体检）

> 审计日期：2026-12-15（Asia/Shanghai）｜审计人：architect（T46）｜审计对象：真实实验主机 `https://192.0.2.138:9443`（T41 升级后构建 `1.0.0.20261215025522.nogit`）+ 当前工作区源码/部署配置/文档
> 审计方式：**只读黑盒**（Windows 管理机 HTTPS/TLS/TCP 探测、未认证 API、静态资源、WebSocket 握手、源码与文档静态核对、隔离本地日志监听测试），**未登录、未使用/索取任何口令或令牌、未修改主机任何配置/账号/会话、未改 `.agent-teams/` 状态文件**。
> 说明：本报告只提出发现与修复建议，不实施修复；修复由 T43/T44/T45 及后续 T47 按归属执行。审计期间 T43/T44/T45 正在并行进行，详见 §7 的并发构建说明。
> **关闭状态注记（2026-12-15 晚）**：§1–§9 为 T46 审计时点事实，保持原样；T49 加性记录见 §10，**T44 最终发布窗口的关闭状态、最终构建/证据与残余注意事项见 §11**。

## 1. 审计结论摘要

- 真实主机 HTTPS 入口、安全响应头、TLS 版本约束、未认证拒绝、生产环境关闭 OpenAPI/Swagger 均表现正确；SPA 与静态资源可访问，`/api/v1/health|ready|version` 正常。
- **3 个 P0 必须闭环**：
  1. **E-01** 实机 WebSocket 握手返回 **404**（缺少 `websockets` 依赖，T43 正在修复，尚未完成实机升级与验证）。
  2. **E-02** 采集健康状态仅按操作系统判断，实机显示 `capture: ready / raw_capture: true`，但未验证 `CAP_NET_RAW`/采集任务/收包；且重启后采集任务被标记失败、不会自动恢复，安装后也不会自动创建采集任务（R1 旁路采集未真正“一键可用”，健康信息误导）。
  3. **E-03** 实机 TLS 证书仍为旧品牌证书（`CN=旧品牌`）（T41 迁移保留了证书），与 README/OPERATIONS 声明的 `CN=sulan-ndr` 不符（T44 待处理）。
- **P1 问题集中在实机凭据卫生、日志接入可发现性、文档漂移与 API 文档遗漏**（E-04～E-08、E-11）；另有 2 个 P2 能力/缓存项（E-09、E-10）。
- **T44 最终状态（详见 §11）**：E-01～E-11 均已关闭/落地；最终构建 `1.0.0.20261215053620.nogit`，`verify_deploy.sh` 17 段 PASS=362/FAIL=0，实机升级、真实 UDP/TCP Syslog、T47 采集恢复、证书重签、凭据清理、零 pyc/零旧品牌、Playwright 9 页面/4 主题验收完成；仍保留的运维注意事项是 `install.sh upgrade` 可能写回失效的 `NDR_INITIAL_ADMIN_PASSWORD`（`doctor` E-04 会告警，需人工删除）。
- 17 项需求在代码/本地测试/模拟/文档层面均有较完整证据，但 R1 实机采集、R8 实机 Syslog 接入、R14/R15 实机实时推送与登录后浏览器 E2E 尚未闭环；详见 §5 矩阵。
- 本地补充证据：`backend/tests/logs` 77 passed（含真实 UDP/TCP socket 监听、CEF 多行、畸形输入存活、TCP octet-counting、启停/删除）；`output/capture/*.log` 14 个历史日志扫描未发现测试口令或 Bearer/refresh token 泄露；工作区无残留 `_pytest_run_tmp`。

## 2. 实机黑盒观测结果

### 2.1 主机与端口

| 项目 | 观测 | 说明 |
|---|---|---|
| 管理入口 | `https://192.0.2.138:9443/` 可达 | 返回溯澜 NDR SPA（`<title>溯澜 NDR</title>`，`meta ndr-version=1.0.0`、`ndr-build=1.0.0.20261215025522.nogit`） |
| 开放端口（从管理机扫描） | `22/tcp`、`9443/tcp` 开放 | `21,80,443,3389,5432,6379,8000,8080` 关闭/过滤；`5514/tcp` 未开放/未监听 |
| 版本接口 | `/api/v1/version` 200 | `name=Sulan NDR`、`version=1.0.0`、`api_version=v1`、`build=1.0.0.20261215025522.nogit`、`git_commit=nogit`、`python_version=3.11.6`、`started_at=2026-12-15T02:56:27.197Z` |
| 健康接口 | `/api/v1/health` 200 | `status=ok`、database ok（约 0.54 ms）、scheduler running、event_bus ok、`capture {status: ready, raw_capture: true, simulated: false}`、websocket connections 0、timestamp UTC Z |
| 就绪接口 | `/api/v1/ready` 200 | `ready` |
| 说明 | 5514 端口是否监听需结合源码/配置；本审计未做远程 UDP 监听推断 | 见 E-05；T41 记录 firewalld 已放行 `5514/udp`、`5514/tcp`，未创建日志源因此不监听 |

### 2.2 TLS 与证书（只读探测，公开证书信息）

- 协议：默认协商 **TLSv1.3 / TLS_AES_256_GCM_SHA384**；TLSv1.2 可接受（ECDHE-RSA-AES256-GCM-SHA384）；TLSv1.0/TLSv1.1 被拒绝（连接断开）。
- 证书：`CN=旧品牌`，`issuer CN=旧品牌`（自签），有效期 `Dec 14 18:42:21 2026 GMT` 至 `Mar 18 18:42:21 2029 GMT`；SAN：`DNS:localhost, DNS:localhost.localdomain, IP:127.0.0.1, IP:192.0.2.138`；SHA-256 指纹 `CB:18:84:43:AA:1C:79:BE:BB:BB:16:C7:E1:19:79:EA:79:D6:7F:7C:9F:CA:AC:B2:D9:BC:78:23:99:FD:E2:65`。
- 结论：仍是旧品牌自签证书，见 **E-03**；服务器证书为自签而非用户 CA 证书。

### 2.3 安全响应头与前端资源

- `/` 与 API 响应均带：`Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`、`Strict-Transport-Security: max-age=31536000; includeSubDomains`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`、`Permissions-Policy: camera=(), microphone=(), geolocation=()`；无 `X-Powered-By`；API 带 `Cache-Control: no-store`。
- SPA 路由 `/`、`/login`、`/dashboards`、`/system/host`、`/screen/overview|topology|geo|attack-chain`、`/events/123` 均返回 200 HTML（SPA shell，`len=1054` 左右）。
- 静态资源 200：`/favicon.svg`（475 B）、`/assets/index-urAHuqVR.js`（1,638,340 B）、`/assets/react-B-YUM0Wi.js`、`/assets/query-BpV0BKXD.js`、`/assets/echarts-L-y0z4Mh.js`、`/assets/index-De9L5bUT.css`（80,558 B）。静态资源响应未观察到 `Cache-Control`/`ETag`（见 E-10，低优先级）。

### 2.4 未认证 API 暴露面

- 以下接口未带凭证均返回 401，JSON 错误体为 `{error:{code,message,details,request_id}}`（`details.reason=missing_credentials`），无 traceback：`/auth/me`、`/auth/2fa/status`、`/alerts`、`/incidents`、`/assets`、`/system/settings`、`/system/info`、`/users`、`/response/firewalls`、`/response/actions`、`/ai/status`、`/distributed/nodes`、`/capture/interfaces`、`/logs/sources`、`/intel/providers`、`/signatures/status`、`/dashboards/overview`、`/search?q=x`。
- 生产关闭文档：`/api/v1/openapi.json`、`/docs`、`/redoc`、`/openapi.json` 不提供 Swagger/OpenAPI。`/api/v1/openapi.json` 返回 404 JSON；`/docs`、`/redoc` 因 SPA 兜底返回 200 HTML（非文档页，但扫描器可能误报，见 E-10 建议）。
- 未知 API `/api/v1/nope` 返回 404 标准错误体，无调试信息/堆栈。
- 未认证探测 `/api/v1/response/devices`、`/api/v1/ai/chat`、`/api/v1/probes` 返回 404 `NOT_FOUND`，属**正确行为**：实际路由为 `/api/v1/response/firewalls`、`/api/v1/ai/...`、`/api/v1/distributed/nodes` 等（本报告不将猜测路径的 404 记为缺陷）。

### 2.5 WebSocket 握手（未认证原始 Upgrade 探测）

- 对 `GET /api/v1/ws` 发送标准 `Upgrade: websocket`（`Sec-WebSocket-Version: 13`），返回：

```http
HTTP/1.1 404 Not Found
server: uvicorn
content-type: application/json
{"error":{"code":"NOT_FOUND","message":"接口不存在","details":[],"request_id":"..."}}
```

- `/api/v1/ws?token=x` 同样 404。该响应是应用层 404，说明 uvicorn 未以 WebSocket 协议处理升级请求（与 T43 根因“运行环境缺少 `websockets` 依赖”一致；T43 已在 `requirements.txt`/`requirements.lock`/wheelhouse 中补齐并正在重建升级）。**在 T43 完成并升级主机前，实机实时推送不可用，是当前 P0 阻塞**。

## 3. 源码、部署配置与文档静态审查

### 3.1 采集与健康判定（R1）

- `backend/app/main.py:142-148`：`_capture_component()` 仅用 `raw = bool(settings.is_linux and not settings.demo_mode)` 判定，返回 `status=ready/raw_capture=raw/simulated=not raw`；未探测 `CAP_NET_RAW`、AF_PACKET socket、当前采集任务/网卡/最近收包。
- `backend/app/domains/capture/service.py:1355-1373`：`recover_stale_tasks()` 将遗留的 running/paused 任务全部改为 `failed`，`last_error="服务重启，任务中断"`，**不自动重启**。
- `backend/app/domains/capture/live_capture.py`：`open_af_packet_socket` 使用 `AF_PACKET/SOCK_RAW/ETH_P_ALL`，`PACKET_MR_PROMISC` 为 best-effort，需要 `CAP_NET_RAW`（systemd 单元已配置 `AmbientCapabilities=CAP_NET_RAW`）；`interfaces.py` 物理网卡选择会排除管理口/回环/虚拟网卡，无 IP 的采集网卡可被选中。
- 采集任务仅在 `POST /capture/tasks`（或 `/capture/replay`）创建，安装/首次启动不会创建默认 live 任务；主链路（live 抓包）实际需人工创建任务，重启后需再次手工启动。T33/T41 未做真实旁路网卡抓包验证。
- 文档（README R1、ARCHITECTURE、OPERATIONS）描述“旁路镜像全流量采集”与“自动选择第二物理网口”，但未清楚说明“需手动创建/重启采集任务”和健康字段的真实含义。

### 3.2 日志接入（R8）

- 日志域支持 `syslog_udp|syslog_tcp|http|file|demo`，默认端口 5514（`backend/app/domains/logs/service.py:51` `DEFAULT_SYSLOG_PORT`，可由 `NDR_SYSLOG_PORT`/源配置覆盖）；启用状态下创建源即启动监听（`service.py:545`），重启后 `on_startup`（`service.py:1784`）会自动恢复所有 enabled 日志源。
- **没有默认日志源种子/安装后默认源**：真实主机未创建日志源，因此 5514 不会监听（T41 的 `docs/DEPLOYMENT_VERIFICATION.md:97,128` 已注明“属预期/未验证”）。README/OPERATIONS 的防火墙与快速开始说明未明确“先在 `/logs` 创建并启用 Syslog 源，否则 5514 无监听”。
- 本地 `backend/tests/logs`：77 passed，包含真实 UDP/TCP socket 收发、CEF 多行、畸形报文存活、TCP 换行/octet-counting、停止/启动/删除；说明实现层可用，缺口在部署引导、文档与实机验收。

### 3.3 设置与默认能力

- `backend/app/domains/system/settings_registry.py`：默认 `upgrade.auto_enabled=True`、`upgrade.interval_minutes=360`、`upgrade.allow_http=False`；`response.live_enabled=False`、`response.require_approval=True`、`host.ops_enabled=False`；`ai.enabled=True`、`ai.privacy_mode=True`；`capture.default_interface=""`、`capture.bpf_filter=""`。默认安全边界符合“模拟/审批优先”。
- 特征库升级源（`/api/v1/signatures/upgrade-sources`）无默认 URL，`sources=[]`（主机实机返回亦为未配置），离线/内置库可用；在线自动升级需管理员显式配置源。AI 默认 `fallback` 模式、无默认远程 Provider；通知渠道无默认；情报 Provider（ThreatBook/OTX/abuse_ch）需 API Key，本地 IOC/缓存可离线工作。文档总体未宣称这些外部能力已开箱联网可用。
- 可选依赖：`cryptography` 不在 `requirements.txt`/`requirements.lock`/wheelhouse —— `backend/app/domains/capture/tls_fingerprint.py` 在缺少它时退化（证书仅保留 sha256/der_length，无 subject/issuer/SAN 等解析）；`paramiko` 同样缺失 —— `backend/app/domains/response/adapters.py` 的 SSH CLI 适配器会抛 `AdapterError`（不可用）。文档仅零散提及“可选”，README 未提示 TLS 证书解析降级与 SSH CLI 开箱不可用（见 E-09）。

### 3.4 文档与 API 契约一致性

- 文档冲突/过期：`README.md:343-345`（720 passed、前端 15 文件/123 用例）与同文件 `README.md:138`（781 passed、17 文件/163 用例）矛盾；`docs/OPERATIONS.md:286` 仍是旧计数。
- `README.md:383-390` 与 `docs/DEPLOYMENT_VERIFICATION.md:23-27` 写死旧包字节数/旧构建号/32 wheels；T43 增加 `websockets` 后 wheel 数与包大小会变化，最终数字需以重建后的 `RELEASE.json`/`SHA256SUMS` 为准。
- `docs/OPERATIONS.md:291` 仍称“未在真实 openEuler 24.03 LTS / 真实 TLS/uvicorn 验证”，与 README §4.2 / 本报告 §2 及 T41 实机验证矛盾；`docs/OPERATIONS.md:214` 写 `/api/v1/upgrade-sources`，实际路由为 `/api/v1/signatures/upgrade-sources`（`backend/app/domains/signatures/router.py:49,424`）。
- 国产防火墙预设：源码 `backend/app/domains/response/vendors.py:37-43` 的六家专用模板为 **H3C、华为（huawei_usg）、安恒（dbappsecurity）、山石（hillstone）、深信服（sangfor_af）、奇安信（qianxin）**；`docs/DEPLOYMENT_VERIFICATION.md:112` 误写为“华为、深信服、奇安信、山石、天融信、启明星辰”；README `R7` 写“11 类国产防火墙厂商适配”也不准确（实为 11 家预设：6 家国产专用 REST 模板 + 3 家国产通用映射 topsec/nsfocus/dptech + 通用 generic；以源码为准）。
- `docs/API.md` 缺漏：以当前 FastAPI OpenAPI（paths=241、operations=328；T43/T44/T45 完成后需重新计数）对照文档表格，文档中已列出的 294 项均存在（0 项失效），但以下 15 个实际 operation 未出现在文档表格中：
  - `GET /api/v1/assets/import/template`
  - `GET /api/v1/assets/network-settings`、`PUT /api/v1/assets/network-settings`
  - `GET /api/v1/detection/engines/{name}`
  - `GET /api/v1/logs/export`、`POST /api/v1/logs/import/dir`、`POST /api/v1/logs/parse/preview`
  - `POST /api/v1/network/dns/preview`、`POST /api/v1/network/interfaces/{name}/preview`、`POST /api/v1/network/routes/preview`
  - `GET /api/v1/search/export`、`GET /api/v1/search/facets`
  - `POST /api/v1/signatures/builtin/{kind}/restore`、`POST /api/v1/signatures/upgrade/check`、`GET /api/v1/signatures/upgrade/summary`
  - （注：`GET /search`、`POST /search/pcap/extract`、`GET /response/vendors`、`GET|PUT /system/settings`、`PATCH /detection/engines/{name}` 在文档正文/其他小节已有描述，仅表格脚本按模式匹配产生假阴性，不计入缺漏。）

## 4. 发现清单（E-xx）

| 编号 | 级别 | 归属建议 | 摘要 |
|---|---|---|---|
| （状态列说明） | — | — | 下表为 T46 审计时点原始记录；“归属建议”列补充了最终处置归属与关闭状态（详见 §10/§11），历史审计事实不改写。 |
| E-01 | P0 | T43（已完成并实机复验，见 §10） | 实机 WebSocket 升级返回 404，缺少 `websockets` 依赖，实时推送不可用 |
| E-02 | P0 | T47（已完成并实机验证，见 §10） | 采集健康仅按 OS 宣称 ready；重启后采集任务不恢复、安装后无默认采集任务 |
| E-03 | P0 | T44（已完成，见 §11） | 实机 TLS 证书仍为旧品牌 CN/SAN/issuer，与文档 CN=sulan-ndr 不符 |
| E-04 | P1 | T47 + T44（已完成清理与 doctor 告警，见 §10/§11） | 已失效的安装初始口令仍明文留在实机 `ndr.env` |
| E-05 | P1 | T47/T49 文档 + T44 实机验证（已完成，见 §11） | 无默认日志源，5514 不监听；文档未明确创建 Syslog 源的步骤，实机未验日志接入 |
| E-06 | P1 | T47/T49/T44（已完成最终数字回填，见 §10/§11） | README/OPERATIONS/部署验证文档测试计数、wheel 数、包大小、构建号、防火墙厂商清单互相矛盾或过期 |
| E-07 | P1 | T49/T44（已修复，见 §10/§11） | OPERATIONS 过期结论（未在 openEuler 实机验证）与错误路由 `/api/v1/upgrade-sources` |
| E-08 | P1 | T49（已修复，见 §10） | API.md 表格缺 15 个实际 operation |
| E-09 | P2 | T49（已修复，见 §10） | 可选依赖 cryptography/paramiko 缺失导致 TLS 证书解析降级、SSH CLI 防火墙适配器不可用，文档/能力标识不足 |
| E-10 | P2 | T47（已修复，见 §10） | 静态资源无 Cache-Control/ETag；生产 `/docs`、`/redoc` 以 SPA 200 兜底而非 404 |
| E-11 | P1（流程） | T44 串行最终窗口（已完成，见 §11） | 审计期间出现并发重建 `dist/`，校验和瞬时不一致；最终证据必须在串行发布窗口重建/重验 |

### E-01 P0 实机 WebSocket 握手 404

- **证据**：§2.5 原始握手响应；T43 任务说明确认根因是发布环境缺少 `websockets`；当前工作区 `backend/requirements.txt`/`requirements.lock`/wheelhouse 已包含 `websockets 15.0.1`（T43 进行中改动）。
- **影响**：实机登录后的实时告警/大屏推送、事件总线前端订阅全部不可用（前端会显示重连/降级）；R14/R15 实机实时能力不成立。
- **修复/验收（T43 收尾）**：完成新的三架构离线包重建 → 串行发布窗口升级主机 → 用一次性 WS 票据验证 `wss://<host>:9443/api/v1/ws?ticket=...` 101 升级与主题过滤（可用临时管理员或现有管理员会话，完事清理临时账号）；无效/过期票据应被拒（4401），不得再是 HTTP 404。同步更新 README/部署验证证据与最终构建号。

### E-02 P0 采集健康误报与重启/安装后不自动采集

- **证据**：`backend/app/main.py:142-148`；`backend/app/domains/capture/service.py:1355-1373`；实机 `/api/v1/health` 返回 `capture {status: ready, raw_capture: true, simulated: false}`；安装脚本/启动流程无自动创建/恢复 live 采集任务；T41 实机验证未包含真实旁路抓包。
- **影响**：运维/大屏会认为实时采集已工作，实际上没有采集任务或服务重启后任务已失败；R1 仅在手动创建任务且进程不重启时可用，且未经过真实镜像网卡验证。
- **修复建议（T47，涉及 models/service/main/docs/tests）**：
  1. 健康判定真实化：检测进程是否具备 AF_PACKET/`CAP_NET_RAW` 能力（可尝试打开并关闭测试 socket，不实际抓包）、当前是否有运行中的 live 任务、采集网卡与最近收包时间；无任务/无权限/网卡不可用返回 `degraded` 并带 `reason`，不得仅凭 Linux 返回 `ready/raw_capture=true`。
  2. 采集任务持久化自启动：为 `CaptureTask` 增加 `auto_start`/`restart_policy`（或等价字段，必要时走 `deploy/migrate.py` 兼容迁移）；启动时对标记 auto_start 的 live 任务自动恢复，失败保留 failed 并给出原因；前端任务创建表单提供“开机自启”；避免无差别重启用户手工暂停的任务。
  3. 文档/UI 明确“需创建采集任务/选择采集口（第二物理口）”，并说明无权限/非 Linux 时的显式降级；补充单元/集成测试（重启恢复、健康真实状态、权限失败降级）。
  4. 验收：在一台有第二物理口/镜像流量的 Linux 环境验证真实收包入库（或在目标主机用 `CAP_NET_RAW` + 真实网卡）；至少验证重启后自动恢复任务且 `health.capture` 反映任务与最近收包。

### E-03 P0 实机 TLS 证书仍为旧品牌

- **证据**：§2.2；`docs/OPERATIONS.md:174`、`README.md:294` 声明自签证书 `CN=sulan-ndr`；`docs/DEPLOYMENT_VERIFICATION.md` 显示 T41 迁移保留了旧证书。
- **影响**：品牌残留于浏览器证书详情/指纹；文档与实机不一致；属 T42 品牌清理残留在实机证书层的漏项。
- **修复建议（T44）**：仅当现有证书为旧品牌默认自签证书（issuer=subject 且 CN 为旧品牌）时，备份旧证书后重新生成 `CN=sulan-ndr`、包含当前主机 IP/主机名 SAN 的 RSA 2048/825 天自签证书并重启；**绝不可覆盖用户替换的 CA 证书**。验收：`openssl s_client -connect 192.0.2.138:9443 -servername ...` 或 Node TLS 读回 subject/issuer/SAN 为新品牌且 HTTPS 正常，旧指纹归档到备份；文档同步记录证书替换。

### E-04 P1 实机 `ndr.env` 残留已失效的安装初始口令

- **证据**：`README.md:214` 与 `docs/OPERATIONS.md:84` 建议首次改密后从 `ndr.env` 移除初始口令；`docs/DEPLOYMENT_VERIFICATION.md:64,118` 明确记录主机 `admin` 已由用户于 2026-12-14 23:36 改密，但 `/opt/sulan-ndr/ndr.env` 的 `NDR_INITIAL_ADMIN_PASSWORD` 原值仍保留（文件 600 root）；后端改密只删除 `<data_dir>/initial_admin_password.txt`（`backend/app/domains/auth/service.py:890-892`），不会处理 `ndr.env`。
- **影响**：失效明文口令仍存在主机环境文件及历史备份中，易被误用/泄露（虽当前登录返回 401）；违反最小凭据留存原则。
- **修复建议（T47，主机操作需管理员授权）**：确认 `admin` 已改密且不再需要该初始口令后，将其从 `/opt/sulan-ndr/ndr.env` 移除或改为随机占位（保持 600，重启/升级不重置管理员口令、不打断用户会话；升级脚本 `install.sh` 读取旧 env 时不应把占位当有效口令重新套用）；`ndrctl doctor` 增加告警：`NDR_INITIAL_ADMIN_PASSWORD` 仍存在且管理员 `must_change_password=0`；长期可在改密成功时安全清理 env（需处理权限/不破坏升级）。
- **约束**：不得为验证而登录/重置 `admin`；不得读取或回显该值到日志/报告；操作前备份 `/opt/sulan-ndr` 并取得管理员确认。

### E-05 P1 Syslog 接入可发现性与实机验证缺口

- **证据**：见 §3.2；实机 `5514/tcp` 未监听；T41 未创建日志源、未验证真实 Syslog 入库；`docs/DEPLOYMENT_VERIFICATION.md:97,128`。
- **影响**：用户按 README 防火墙放行 5514 后发送 syslog 不会入库，容易误判为缺陷；R8 实机路径尚未闭环。
- **修复/验收（T47）**：README/OPERATIONS 快速开始与防火墙小节明确写出“需先在 `/logs`（或 `POST /api/v1/logs/sources`，`source_type=syslog_udp|syslog_tcp`，port=5514，enabled=true）创建并启用日志源；监听器随源启动，重启后自动恢复”；在真实主机创建临时日志源，实发 UDP+TCP RFC3164/CEF 各一条并核对 `GET /api/v1/logs/stats`/entries 入库，验证后删除临时源或保留为受控演示源（不修改用户现有数据）；补充部署验证文档证据。可选：`ndrctl doctor` 在无任何 enabled 日志源时给出提示（非错误）。

### E-06 P1 文档计数/发布信息/厂商清单漂移（需在最终发布窗口统一）

- **证据**：`README.md:138` vs `README.md:343-345`、`docs/OPERATIONS.md:286`（781/17/163 vs 720/15/123）；`README.md:354,383-390`、`docs/DEPLOYMENT_VERIFICATION.md:23-27` 的构建号/包大小/32 wheels 为 T41 时点，T43 增补依赖、T44/T45 改动后均会变化；`docs/DEPLOYMENT_VERIFICATION.md:112` 六家国产厂商名单与源码不符（源码见 §3.4）；`README.md:40` “11 类国产防火墙厂商”用词不准确。
- **影响**：交付文档自相矛盾，审计/验收无法判断哪个数字是最终证据；厂商清单错误影响能力理解（虽 11 家预设均存在）。
- **修复建议（T47，最终发布窗口）**：等 T43/T44/T45 全部合并后，按最终源码重建三架构包，然后统一更新 README/OPERATIONS/DEPLOYMENT_VERIFICATION/QA_REPORT：全量后端测试、前端测试文件/用例数、部署验证 PASS 数、三包字节数/哈希、构建号、wheel 数一律取最终一次运行结果；建议把重复计数收敛为单一位置或提供生成校验；修正六家国产厂商名单为 H3C/华为/安恒（dbappsecurity）/山石/深信服/奇安信，并准确描述 11 家预设构成。

### E-07 P1 OPERATIONS 过期结论与错误路由

- **证据**：`docs/OPERATIONS.md:291` 与实机/T41 矛盾；`docs/OPERATIONS.md:214` 路由错误（实际 `/api/v1/signatures/upgrade-sources`，`backend/app/domains/signatures/router.py:49,424`）。
- **修复**：改写 §14 为“已在真实 openEuler 24.03 x86_64 验证原生安装/升级/TLS/HTTPS/部分新功能接口；未验证 Docker/aarch64/真实旁路抓包/external 联动/浏览器 E2E”；修正路由并给出在线升级源配置路径/示例。

### E-08 P1 API.md 缺漏 15 个 operation

- **证据**：§3.4 列表；核对方法：`app.openapi()["paths"]`（241 paths / 328 operations）对比 `docs/API.md` 表格（294 项全部存在，15 项未列出）。
- **修复**：在对应小节补齐上述 15 个 operation 的请求参数/权限/响应/错误码摘要；在 T43/T44/T45 后重新生成对比（路由可能变化）；可增加只读文档覆盖率检查脚本/测试防回归。

### E-09 P2 可选依赖缺失导致能力降级但不显式

- **证据**：`requirements.txt`/`requirements.lock`/wheelhouse 均无 `cryptography`、`paramiko`；`tls_fingerprint.py` 缺 cryptography 时退化为仅 sha256/der_length；`adapters.py` SSH CLI 抛 `AdapterError`。
- **影响**：R2 TLS 证书元数据（subject/issuer/SAN/有效期）在默认离线发布包中不可用；R7 中依赖 SSH CLI 的厂商适配器无法 live 执行（REST/Webhook/模拟仍可用）。
- **修复建议（T47）**：至少在 README 能力边界/API 文档明确默认包不含这两个可选依赖及降级表现；在 `/api/v1/health` 或检测/响应能力接口返回 `capabilities.tls_cert_parse`/`ssh_cli` 可用标志，前端能力提示；如能在 Linux 离线 wheelhouse 补充 manylinux 轮子则优先补齐并重测。

### E-10 P2 静态资源缓存与生产 `/docs` SPA 兜底

- **证据**：§2.3 静态资源未见 `Cache-Control`/`ETag`；`/docs`、`/redoc` 返回 200 SPA HTML（非 Swagger，符合 SPA 兜底，但扫描器可能误报）。
- **建议**：对带内容哈希的 `/assets/*` 设置 `Cache-Control: public, max-age=31536000, immutable`，`index.html` 设置 `no-cache`；生产模式对 `/docs`、`/redoc` 返回 404 JSON（或明确保留 SPA 兜底并在文档说明），不影响 `/api` 404 语义。可选优化，非阻塞。

### E-11 P1（流程）并发重建下的校验和/证据时序

- **观测**：T46 审计期间（约 11:37-11:38）检测到另一任务正在写 `dist/` 并运行 `verify_deploy.sh`（PID 53732 等），`dist/` 一度为空，`sha256sum -c dist/SHA256SUMS` 瞬时失败；随后继续重建。该现象**不是产品缺陷**，故未归为 E-01～E-10 功能问题，但说明：
  - 在 T43/T44/T45 并行修改依赖/前端/迁移与重建期间，不得用旧 `dist` 校验和或 T41 的 PASS=330 作为最终证据；
  - 最终发布必须在串行窗口完成：源码冻结 → 重建 `frontend/dist` 与三架构离线包（`--out dist`）→ `sha256sum -c` → 全量测试/冒烟/verify_deploy → 实机升级 → 回填文档证据；
  - 审计/验收命令应避免与构建/部署脚本并发写同一目录（T47 验收时注意）。

## 5. 17 项需求追踪与实机成熟度矩阵

图例：✅ 有代码+自动化测试/模拟证据；🟡 部分证据或实机未闭环；⛔ 当前实机阻塞/待修复。

| 需求 | 本地/代码证据 | 实机观测（T46） | 结论与缺口 |
|---|---|---|---|
| R1 旁路镜像全流量采集 | capture 域、AF_PACKET 源码、回放/demo、单元/集成测试；T33/T41 未做真实抓包 | health 显示 ready/raw=true，但无任务/收包验证；重启不恢复 | ⛔ E-02；需真实抓包验收 |
| R2 深度协议解析 | Flow/DNS/TLS/文件还原/PCAP 回放测试（T15/T16 等）；demo PCAP | 未登录未验证实机解析；默认包缺 cryptography | 🟡 回放/本地通过；TLS 证书元数据降级（E-09） |
| R3 多引擎威胁检测 | IDS/AV/行为/异常/IOC/沙箱静态测试；实机内置库 IPS 105/AV 53（T41） | 内置库接口经 T41 实机验证（本次未登录复测） | ✅/🟡 本地与内置库通过；真实流量检测待 R1 |
| R4 事件关联与攻击链 | 关联规则/事件/攻击链测试与演示种子；本地 UI 走查 | 未登录复测 | ✅ 本地/测试通过；实机登录后 E2E 待验 |
| R5 全流量回溯 | search 跨域检索测试；本地 UI 测试；API 文档 | 未认证 401 正常；登录后未复测 | ✅ 本地通过；实机待 E2E |
| R6 PCAP 取证 | PCAP 切片/导出/上传下载/409 测试；冒烟 88 项 | 未登录复测 | ✅ 本地/冒烟通过；实机待验 |
| R7 响应与防火墙联动 | 11 家预设、模拟/live 门禁、审批/回滚测试；实机 `/response/vendors` 11 家（T41） | 默认模拟安全；paramiko 缺失使 SSH CLI live 不可用 | 🟡 模拟通过；外部 live/SSH CLI 受限（E-09） |
| R8 资产与日志融合 | 资产台账/导入/画像测试；日志 77 tests 通过（真实 socket）；实机 5514 未监听 | 无默认源；未验实机 Syslog 入库 | 🟡 E-05；需创建日志源并实机验证 |
| R9 AI 研判 | Provider/隐私/降级/报告/用量测试；实机 T41 验证 API 降级路径 | 默认无远程 Provider，fallback 可用；远程未配置 | ✅ 降级路径通过；远程 AI 未验 |
| R10 告警播报 | 5 渠道/路由/静默/重试/播报队列测试；前端 TTS 本地走查 | 外部渠道未配置；浏览器 TTS 受自动播放限制 | 🟡 模拟/本地通过；外部投递与实机浏览器待验 |
| R11 分布式部署 | probe 源码/离线队列/中心 API/幂等上传测试；探针模板 | 主机未部署探针；`/distributed/nodes` 未认证 401 正确 | ✅ 本地/模拟通过；实机探针联调未验 |
| R12 一键部署 | install.sh/升级/回滚/备份恢复；verify_deploy T44 最终 17 段 PASS=362/FAIL=0（旧品牌自动迁移已移除） | 真实 openEuler 24.03 x86_64 原生安装/升级/TLS/WS/Syslog/采集/Playwright 实机验收完成（T43/T44）；本次黑盒为历史 | ✅ 原生实机最终通过（T44，见 §11）；Docker/aarch64 未验 |
| R13 特征库自动升级 | 内置库/离线导入激活回滚/本地 HTTP 源升级管道测试；实机内置库 T41 | 升级源未配置，无外网下载验证 | ✅ 离线/内置通过；在线源未验 |
| R14 态势大屏 | 4 屏路由/组件/本地截图与测试；实机 SPA 路由 200 | 实机 WS 404（E-01）→ 实时推送不可用；登录后自动化 E2E 未验 | ⛔ 实机实时能力阻塞；T43 修复后复验 |
| R15 综合运营控制台 | 26 路由/组件/测试/本地截图；实机 SPA shell/静态资源 200 | 登录后功能未复测；实时推送受 E-01 影响 | 🟡 本地通过；实机登录后 E2E 待验 |
| R16 认证与安全 | 最终安全/核心回归（T44 增量 tests/core+security 133 passed）；实机未认证 401/安全头/TLS1.0-1.1 拒绝/OpenAPI 关闭 | T46 黑盒发现卫生项（证书/失效口令/静态缓存/docs 暴露）已由 T43/T44/T47 关闭（见 §10/§11）；localStorage token 等已知残余风险仍记录 | ✅ 卫生项已关闭（T44）；残余风险已记录 |
| R17 测试与运维交付 | T44 最终：后端全量 861 passed、冒烟 88/88、前端 23 文件/223 + tsc/build、verify_deploy 17 段 PASS=362/FAIL=0、构建 `1.0.0.20261215053620.nogit` | E-06/E-07/E-08 文档计数/路由/厂商清单漂移已修复并统一回填（§10/§11） | ✅ 最终发布窗口关闭（T44，见 §11）；未验边界见 §11 |

### 17 项需求的公共未验证边界

- Docker 守护进程构建/运行、Docker 旧品牌迁移、真实 aarch64 主机：未验证（仅模拟/参数校验）。
- 真实旁路镜像抓包、真实 firewall live 外呼/REST/Webhook/SSH、真实企业微信/飞书/钉钉/SMTP、真实远程 AI、公网特征库/GeoIP 下载：未验证（模拟/降级/本地桩覆盖）。
- 登录后自动化浏览器 E2E 与实机多分辨率视觉走查：T46 只做未认证黑盒；T45 主题/外观改动后需实机浏览器复验。
- 实机 5514 Syslog 收发、实机 WS 票据推送、重启后采集自动恢复：待 T43/T47 修复后补证。

## 6. 给 T47 的修复与验收清单（优先级顺序）

| 顺序 | 项 | 归属 | 验收标准/验证命令 |
|---|---|---|---|
| 1 | E-01 完成 T43：依赖/wheelhouse 补齐，重建三架构包，串行窗口升级主机；验证 WS 票据连接 101 与无效票据拒绝（非 404） | T43 → 发布窗口 | 主机 `wss://` 握手成功；`/api/v1/health.websocket` 有可用运行时；更新最终构建号与 README/验证文档；`sha256sum -c dist/SHA256SUMS` OK |
| 2 | E-02 采集健康真实化 + 采集任务自启动/重启恢复 + 文档/测试 | T47 | 单测/集成覆盖：无权限/无任务→degraded+reason；服务重启后 auto_start live 任务恢复；health 返回 active task/interface/last_packet_at；实机（或具备 CAP_NET_RAW 的第二网口）验证收包；`backend/tests/capture` 与相关测试全绿 |
| 3 | E-03 旧品牌自签证书替换为 `CN=sulan-ndr`（备份旧证书，不覆盖用户 CA 证书） | T44 | 主机证书 subject/issuer/SAN 为新品牌；HTTPS 200；`ndrctl doctor` 正常；旧指纹归档备份 |
| 4 | E-04 主机管理员授权后清理 `ndr.env` 残余初始口令；`ndrctl doctor` 增加告警；升级不重置管理员口令/会话 | T47 + 管理员 | 清理后 `/api/v1/auth/login` 对旧初始口令仍 401、当前管理员正常；doctor 告警测试；升级脚本回归（verify_deploy）；不读取/回显口令 |
| 5 | E-05 文档明确创建 Syslog 日志源步骤；实机创建临时源验证 UDP/TCP 入库后清理 | T47 | README/OPERATIONS 更新；主机 UDP/TCP 各一条日志入库、日志源统计正确；本地 `pytest backend/tests/logs` 全绿 |
| 6 | E-06/E-07 全量文档一致性修正（计数、wheel 数、包大小/哈希、构建号、厂商清单、OPERATIONS 过期结论与错误路由） | T47（T43/T44/T45 合并后） | `rg`/人工核对无矛盾；三包大小/哈希与 `SHA256SUMS` 和 `RELEASE.json` 一致；厂商名单与 `vendors.py` 一致 |
| 7 | E-08 API.md 补 15 个 operation 并重新比对最终 OpenAPI | T47 | 文档表格覆盖全部 OpenAPI operations（脚本/记录）；路由无遗漏；所有文档化路径可解析 |
| 8 | E-09 可选依赖能力边界文档化/能力标志（或补齐 wheel） | T47 | README/API 说明降级；能力接口/UI 标识 `tls_cert_parse`/`ssh_cli`；如补 wheel 则验证 TLS 证书解析与 SSH CLI 适配器单测 |
| 9 | E-10 静态资源缓存头/生产 docs 路径（可选） | T47 | 响应头验证：hashed assets immutable、index no-cache；`/docs` 行为符合文档 |
| 10 | E-11 最终串行发布窗口：全量测试、冒烟、verify_deploy、主机升级复验、文档回填、清理临时文件/进程 | 发布窗口 | 全量 pytest（无新增失败）、前端 tsc/vitest/build、smoke 88+、verify_deploy 全 PASS、主机黑盒+认证后关键路径复验、`sha256sum -c` OK、TEMP/工作区清理 |

## 7. 审计边界与不误报说明

- **无主机 shell/文件访问**：T46 未 SSH/登录主机，也未读取主机文件；systemd 状态、文件属主/权限、`ndr.env` 内容、firewalld 配置等来自 T41 的 `docs/DEPLOYMENT_VERIFICATION.md` 记录，本报告未独立复核（§2 的黑盒观测除外）。
- **未使用/未修改任何凭据**：没有登录后台、没有创建/删除账号、没有修改管理员口令或会话；因此登录后的 API/UI 功能（告警、事件、检索、PCAP、响应、AI、日志源、特征库升级等）未在实机复测，依赖已有 T41 证据与本地自动化测试。
- **WebSocket 404 与 T43**：T43 正在处理此问题，本报告记录的是 T46 时点实机状态；T43 完成后需重新探测，不把修复中的已知问题当新缺陷重复派单。
- **并发构建瞬时校验失败**：见 E-11，属于流程时序，非产物缺陷；本报告未据该瞬时失败判定离线包损坏。
- **端口探测局限**：远程端口扫描只能说明 TCP 可达性；UDP 5514 是否监听以源码/配置与后续实机创建日志源测试为准。
- **敏感信息**：本报告不含任何口令/令牌/私钥；TLS 指纹为公开证书信息；历史日志扫描 14 个文件 0 命中（测试口令/Bearer/refresh token/TOTP 密钥模式）。
- **未创建任何恶意样本/EICAR 文件**；未编辑 `.agent-teams/`；临时脚本与 pytest 临时目录在收尾时清理（见 §8）。

## 8. 证据与复现参考

```bash
# 1) 实机健康/版本/未认证拒绝（只读）
curl -k -sS https://192.0.2.138:9443/api/v1/health
curl -k -sS https://192.0.2.138:9443/api/v1/version
curl -k -sS -o /dev/null -w '%{http_code}\n' https://192.0.2.138:9443/api/v1/alerts
curl -k -sS https://192.0.2.138:9443/api/v1/openapi.json   # 期望 404 NOT_FOUND

# 2) TLS 证书/协议（Node tls 或 openssl；openssl 不在 Windows PATH 时用 Git Bash/主机）
# openssl s_client -connect 192.0.2.138:9443 -showcerts </dev/null 2>/dev/null | openssl x509 -noout -subject -issuer -dates -ext subjectAltName

# 3) WebSocket 未认证升级探测（期望修复后为 401/4401 而非 404；Python 标准库示例）
#   发送 GET /api/v1/ws HTTP/1.1 + Upgrade: websocket / Connection: Upgrade / Sec-WebSocket-Key / Sec-WebSocket-Version: 13

# 4) 本地日志测试
cd backend && python -m pytest tests/logs -q -o addopts='' -p no:warnings --basetemp=%TEMP%\ndr_bt_logs

# 5) API.md 覆盖核对（FastAPI 0.13x 使用 app.openapi()['paths']，不要用 app.routes）
# python 读取 app.openapi()['paths']，按 method+path 与 docs/API.md 表格路径比对

# 6) 最终发布后校验（在无并发构建的串行窗口）
cd src && bash deploy/tests/verify_deploy.sh --bundle ../releases/sulan-ndr-1.0.0-offline-all.zip
cd .. && sha256sum -c releases/SHA256SUMS
```

## 9. 审计产物与清理

- 本报告为 T46 唯一交付文件：`docs/ENV_AUDIT.md`。
- T46 未提交代码/配置/主机改动；临时探测脚本与临时测试目录位于 `%TEMP%/ndr_t46_*`，收尾时删除；历史他人目录 `ndr_test_*` 不动。
- 审计期间工作区根目录生成的临时 REPL 文件（如 `.ptc-repl-*.js`）仅在确认属于本次工具执行时清理，不触碰其他任务文件。


## 10. T49 修复状态（加性注记，2026-12-15；不改写 §1–§9 的 T46 审计事实）

> 以下仅记录 T46 发现项的后续处置归属与已验证结果；原审计时点（2026-12-15 上午）的观测与数字保留为历史证据。

| 发现 | 处置归属 | 状态与说明 |
|---|---|---|
| E-01 生产 WebSocket Upgrade 返回 404 | T43 | **已修复并实机复验**：`websockets==15.0.1` 进入 requirements/lock/双架构 wheelhouse（各 33 wheel），`/health` 加性暴露 `websocket.server`；真实主机 Upgrade 无效 ticket 返回 101 后 close 4401，有效票据 wss ping/pong 与总览页实时通道正常（`docs/DEPLOYMENT_VERIFICATION.md`、`docs/QA_REPORT.md` §10）。 |
| E-02 `/health` 采集健康未反映真实能力/流量 | T47 | **已修复**：`components.capture` 改为 CaptureHealth 真相快照（能力+任务+runner+近 60s 报文合取，无流量/无能力/模拟仅降级并给原因，不伪装 ready）；`restart_policy`/启动恢复不把实时采集降级为 demo；见 `docs/API.md` §17.1 与 `docs/QA_REPORT.md`。 |
| E-03 主机证书仍为旧品牌 CN | T44 | **已关闭（T44 实机，见 §11）**：旧品牌默认自签证书先备份，随后重签为 `CN=sulan-ndr` / `issuer=CN=sulan-ndr`，有效期至 2029-03-19，SAN `DNS:localhost, DNS:localhost.localdomain, IP:127.0.0.1, IP:192.0.2.138`，SHA-256 指纹 `F9:04:24:39:42:76:D4:68:79:23:7B:E0:63:A7:9B:68:9F:5A:2A:33:5E:CC:AE:4B:7E:F8:A9:FA:F0:41:D6:2F`；权限保持 `ndr:ndr` `server.key 600`、`server.crt 644`，HTTPS 正常，旧证书备份已随临时目录清理。 |
| E-04 `ndr.env` 保留已失效初始口令 | T49 文档 / T44 主机 | **已关闭（T44，见 §11）**：文档已如实说明改密只删 `data/initial_admin_password.txt`；T44 实机升级后再次检查并删除失效的 `NDR_INITIAL_ADMIN_PASSWORD` 行（首行注释改为新品牌、权限保持 600），`admin` 登录状态/口令未被修改；`install.sh` 的 `doctor` 新增只读 E-04 告警（`must_change_password=0` 且键存在时 WARN，不回显值），`verify_deploy.sh` 覆盖；实机 `ndrctl doctor` 最终 PASS=22 / WARN=0 / FAIL=0。**残余注意事项**：`install.sh upgrade` 重写 `ndr.env` 时会从旧环境带回该键（T44 主机升级已实际复现一次），升级后需人工删除并依赖 `doctor` 告警；后续建议升级时不再写回用户已删除的键。**T59 已修复源码**：`install.sh upgrade` 仅在尚无管理员/首次安装等场景写入该键，用户已删除的键不再回写、已有值不覆盖、管理员口令不重置；`verify_deploy.sh` 第 15 节新增真实登录探针断言（待 T55 重建最终包与实机复验）。 |
| E-05 Syslog 5514 默认不监听/缺少上线指引 | T49 文档 / T44 实机 | **已关闭（T44，见 §11）**：`docs/OPERATIONS.md` §8.3 已说明默认无日志源、5514 不监听及创建/验证/清理步骤；T44 实机创建临时 `syslog_udp` 与 `syslog_tcp` 源并同时监听 `0.0.0.0:5514`，发送 UDP RFC3164（`<34>Oct 11 22:14:15 fw1 app[1]: src=1.2.3.4 dst=10.0.0.5 msg test`）与 TCP CEF 换行样例各一条，核对 entries/stats：UDP `parse_status=parsed`、格式 `rfc3164`、`severity=critical`、`level_raw=2`、src 1.2.3.4→10.0.0.5；TCP 格式 `cef`、`severity=high`、`level_raw=8`、src 198.51.100.77→10.9.9.9:443、action blocked、log_type ids；源计数/最近接收正确，删除源后 5514 释放且测试日志清除。期间发现并修复缺陷：`ListenerManager._check_port` 未区分 UDP/TCP 导致同数值端口冲突（409），现按传输类型允许共存（同传输仍 409），新增 `test_udp_and_tcp_can_share_same_port`，`backend/tests/logs` 78 passed。 |
| E-06 测试计数/包尺寸构建号/厂商表述等文档漂移 | T49（非最终数字）/ T44（最终数字） | **已关闭（T44 最终回填，见 §11）**：最终构建 **`1.0.0.20261215053620.nogit`**：x86_64 17,434,955 B `91e15028…cfb1b8`、aarch64 17,257,226 B `144e67f1…e58d2b`、offline-all 28,513,036 B `74dbe9bc…5525d0`，`SHA256SUMS` 三行一致；双架构 wheelhouse 各 33 wheel；后端全量 **861 passed / 0 failed / 0 skipped**、后端冒烟 **88/88**、前端 **23 文件 / 223 用例** + tsc 0 + build 0；`verify_deploy.sh` **17 段 PASS=362 / FAIL=0**；README、`docs/DEPLOYMENT.md`、`docs/OPERATIONS.md`、`docs/QA_REPORT.md`（新增 §12）、`docs/DEPLOYMENT_VERIFICATION.md`、`docs/modules/logs.md` 已统一为最终数字/构建号/哈希并标注历史时点；防火墙表述统一为 11 个预设（6 家专用 REST：H3C/华为 USG/安恒/山石/深信服/奇安信 + 天融信/绿盟/迪普 REST 通用映射 + 启明星辰 webhook + generic）。 |
| E-07 OPERATIONS 过期结论与错误升级源路由 | T49 / T44 | **已修复并更新到 T44 最终**：升级源路由修正为 `/api/v1/signatures/upgrade-sources` 等；验证边界更新为 T44 最终 17 段 PASS=362、真实 openEuler 24.03 由 T33/T41/T43/T44 实机验证（含 T44 的 WS、E-05 Syslog、T47 采集恢复、Playwright 9 页面/4 主题），旧品牌自动迁移能力已在 T44 移除并同步删除“含旧品牌迁移”能力表述（T41/T43 迁移仅历史记录）；未验证项改为真实 Docker 守护进程/aarch64/全页面逐项 CRUD 与表单自动化/外部联动与公网升级源；容器名 `sulan-ndr-center`，健康检查含 `websocket.server`。 |
| E-08 API.md 缺失端点 | T49 | **已修复**：以 `app.openapi()` 为单一事实源核对（路径参数按段归一化、组合方法拆分），补齐 20 个缺失操作后 **329/329，缺失 0 / 文档多余 0**；同时更新 `websocket.server`、`/system/info` 能力字段、`/system/settings`（54 项）、58 张表（含 `ws_tickets`）、防火墙厂商说明与 `/response/vendors` 行。 |
| E-09 可选依赖能力不可见 | T49 | **已修复**：`GET /api/v1/system/info` 加性新增 `features.tls_cert_parse`/`features.ssh_cli` 与顶层 `capabilities.{tls_cert_parse,ssh_cli}`（`available/module/reason/detail/version`，缺失或导入失败均 200 降级）；无 `cryptography` 时 TLS 证书仅回退 `sha256`/`der_length`，无 `paramiko` 时 SSH CLI 适配器明确不可用；默认发布包不含两者（发布包能力显示 false，未新增 wheel；T44 主机未单独复测该能力接口，判定依据为发布包依赖清单）。新增测试 `backend/tests/domains/test_system_capabilities.py`。 |
| E-10 静态资源缓存与生产文档端点 | T47 | **已修复**：`/assets/*` 命中 200/206/304 返回 `Cache-Control: public, max-age=31536000, immutable`；`index.html`/SPA 回退 `no-cache, must-revalidate`；生产 `/docs`、`/redoc`、`/api/v1/openapi.json` 返回 404 JSON（不落 SPA）。见 T47 记录与 `backend/tests/core/test_e10_docs_cache.py`。 |
| E-11 发布串行约束 | T44 | **已完成（T44 串行最终窗口，见 §11）**：T44 在无并发构建窗口按最新源码重建三架构离线包（build `1.0.0.20261215053620.nogit`）、`SHA256SUMS` 三包校验一致、最终 verify_deploy 17 段 PASS=362/FAIL=0、后端全量 861/冒烟 88/前端 223 全过、主机升级到最终构建并完成 WS/E-05/T47/Playwright 验收与文档回填。 |

- T49 修改范围仅 `docs/**`、`README.md`、`backend/app/domains/system/info.py`、`backend/tests/domains/test_system_capabilities.py`；未修改前端、部署脚本、wheelhouse/requirements、`main.py` 或主机状态。

## 11. T44 最终发布窗口关闭记录（2026-12-15）

> 本节记录 E-01～E-11 的最终关闭证据与剩余注意事项；§1–§10 保留为 T46/T49 历史记录。运行与测试证据的权威详情见 `docs/DEPLOYMENT_VERIFICATION.md`、`docs/QA_REPORT.md` §12。

| 发现 | 最终状态 | 关闭证据（T44 最终窗口） |
|---|---|---|
| E-01 实机 WS 404 | ✅ 已关闭 | `websockets>=15.0,<16.0`、lock `websockets==15.0.1`、双架构 wheelhouse 各 33 wheel；`/health` 加性 `websocket.server`；T43/T44 主机真实无效 ticket Upgrade 返回 `101` 后 close `4401`（不再 404），认证 wss `ping`→`pong`，连接计数 `0→1→0`；Playwright 登录后无重连横幅、`aria-label="实时连接：实时"`。 |
| E-02 采集健康/恢复/默认任务 | ✅ 已关闭 | T47 采集健康真实化（`CaptureHealth`，能力+任务+runner+近 60s 报文合取）；T44 实机生产任务 #1 `旁路实时采集` ens192 `running/on_boot`，`/health` `capture.ready=true` 且近 60s 收包；隔离实例验证首次启动自动创建默认旁路采集（`.capture_auto_created`）、重启 on_boot 恢复、`paused` 与 `restart_policy=none` 不自动恢复并降级 `no_live_task`；`backend/tests/domains/test_system_host_metrics.py` 等通过。 |
| E-03 旧品牌证书 | ✅ 已关闭 | 旧自签证书备份后重签 `CN=sulan-ndr` / `issuer=CN=sulan-ndr`，有效期 2026-12-15 05:14:29Z 至 2029-03-19 05:14:29Z，SAN `DNS:localhost, DNS:localhost.localdomain, IP:127.0.0.1, IP:192.0.2.138`，SHA-256 指纹 `F9:04:24:39:42:76:D4:68:79:23:7B:E0:63:A7:9B:68:9F:5A:2A:33:5E:CC:AE:4B:7E:F8:A9:FA:F0:41:D6:2F`；权限 `ndr:ndr`（key 600 / crt 644）；HTTPS 正常，旧证书备份已清理；仅替换旧品牌自签证书，未覆盖用户 CA。 |
| E-04 失效初始口令 | ✅ 已关闭（有升级注意点） | T44 升级后 `ndr.env` 仍被写回失效 `NDR_INITIAL_ADMIN_PASSWORD`；已删除该行并改首行注释为新品牌（权限 600，不读取/回显口令），`admin` 行及会话摘要未变（`must_change_password=0`）。`install.sh doctor` 新增 E-04 只读告警并由 `verify_deploy` 覆盖，实机 `ndrctl doctor` 最终 PASS=22 / WARN=0 / FAIL=0。**注意**：`install.sh upgrade` 重写 `ndr.env` 可能再次带回该键（T44 时点）；**T59 已修复源码**：升级保留用户删除结果、不回写已删除键，且新增隔离真实登录探针断言（待 T55 重建最终包/实机复验）。 |
| E-05 实机 Syslog | ✅ 已关闭 | T44 实机同端口 `0.0.0.0:5514` UDP+TCP 监听；UDP RFC3164 与 TCP CEF 样例解析入库（字段/计数/最近接收正确）后删除源并清理日志；修复 `ListenerManager._check_port` 按传输类型区分端口（UDP/TCP 可共享数值端口，同传输仍 409，`test_udp_and_tcp_can_share_same_port`）；`tests/logs` 78 passed；`docs/OPERATIONS.md` §8.3 已给出上线步骤。 |
| E-06 文档漂移 | ✅ 已关闭 | 最终构建 `1.0.0.20261215053620.nogit`；三包大小/哈希见 `dist/SHA256SUMS`（x86_64 17,434,955 B / aarch64 17,257,226 B / offline-all 28,513,036 B），wheelhouse 33，后端 861 / 冒烟 88/88 / 前端 23 文件 223 / verify 17 段 PASS=362；README、DEPLOYMENT、OPERATIONS、QA_REPORT（§12）、DEPLOYMENT_VERIFICATION、modules/logs 已统一并标注历史时点；防火墙预设统一为 11 家（6 家专用 REST + 天融信/绿盟/迪普 REST 通用映射 + 启明星辰 webhook + generic）。 |
| E-07 OPERATIONS 结论/路由 | ✅ 已关闭 | OPERATIONS 验证边界更新为 T44 最终且旧品牌自动迁移标为 T44 已移除；升级源路由为 `/api/v1/signatures/upgrade-sources` 等；容器名 `sulan-ndr-center`。 |
| E-08 API.md 缺漏 | ✅ 已关闭 | T49 以 `app.openapi()` 对齐补齐 20 个缺失操作后 329/329（缺失 0/多余 0）。 |
| E-09 可选依赖能力 | ✅ 已关闭 | T49 能力字段与降级说明；默认包不含 cryptography/paramiko，未新增 wheel。 |
| E-10 静态缓存/docs 端点 | ✅ 已关闭 | T47 已实现 `/assets/*` immutable、index no-cache、生产 `/docs` `/redoc` `/openapi.json` 404 JSON；T44 实机复测通过。 |
| E-11 串行窗口 | ✅ 已关闭 | T44 串行窗口完成最终构建、`sha256sum -c` 一致、本地全部门禁复跑、主机升级到最终构建、实机验收与文档回填；验证与构建过程中仓库零 pyc、旧品牌扫描 0 命中。 |

### T44 最终实机验收摘要（192.0.2.138，openEuler 24.03 LTS-SP2 x86_64）

- 升级：`install.sh upgrade --offline --bundle /tmp/t44_sulan-ndr-1.0.0-offline-all.tar.gz --yes` 退出码 0；新 release `1.0.0-20261215-053931`，自动备份 `pre_upgrade_1.0.0_20261215-053931.tar.gz`；systemd `active/enabled`；升级后 `/opt/sulan-ndr` 零 pyc。
- 接口：`/api/v1/health` 200（`capture.ready=true`、`websocket.server={available:true,implementation:"websockets",version:"15.0.1"}`）；`/ready` 200；`/version` 200（`name=Sulan NDR`、`build=1.0.0.20261215053620.nogit`）；生产文档端点 404 JSON；`/assets/*` `immutable`、HTML `no-cache`；CSP/HSTS 等安全头齐全。
- 凭据与数据保护：`admin` 行摘要（`[已脱敏]`）、`refresh_tokens`（31 行）、`ws_tickets`（603 行）、`api_tokens`（0 行）与升级前一致，未重置口令或 `must_change_password=0`；临时验收管理员 `t44_verify` 及其 tokens 已删除并 VACUUM，审计日志保留。
- 浏览器（Playwright Chromium headless，1920×1080）：登录后遍历 9 页面（5 控制台页 + 4 大屏）无错误横幅、无 console/page 错误；4 主题（xuanqing/haoyue/liujin/qinglan）切换即时生效、刷新保持、中文名正确；12 张截图位于 `output/capture/t44-*.png`。
- 卫生：临时文件/旧 release/旧品牌备份/旧日志/旧 journal/旧缓存已清理；主机文件+文本旧品牌 0 命中、DB 文本旧品牌 0 命中；保留两份已扫描零旧品牌备份：`backup_1.0.0_20261215-053642.tar.gz`（1,218,222 B）与 `pre_upgrade_1.0.0_20261215-053931.tar.gz`（1,246,030 B）。

### T44 后仍保留的未验证边界与注意事项

- **未验证**：真实 Docker 守护进程构建/运行、真实 aarch64 设备、真实外部联动（防火墙 live 外呼、通知渠道、远程 AI、公网特征库/GeoIP 升级源）、全页面逐项 CRUD/表单自动化浏览器交互、SIG/长期稳定性压力测试。
- **已移除能力**：旧品牌安装目录/服务单元的实机迁移与 `NDR_LEGACY_*` 兼容常量在 T44 删除，不再提供旧安装自动迁移；仅支持 `/opt/sulan-ndr` 与 `sulan-ndr.service`。
- **升级注意点（T59 已修复）**：`install.sh upgrade` 不再回写用户已删除的 `NDR_INITIAL_ADMIN_PASSWORD`，也不重置管理员口令；待 T55 重建最终包并升级实机复验。历史 T44 时点升级曾写回该键，升级后检查并删除该行即可，`ndrctl doctor` 会给出 E-04 告警。
- **无口令/令牌落盘**：本报告不含任何口令、令牌或私钥；证书指纹为公开信息。
