# 溯澜 NDR（Sulan NDR）总体架构

> 版本：v1.0.0 ｜ 文档状态：契约基线（t1 产出，变更走 [OWNERSHIP.md](./OWNERSHIP.md) 流程）
>
> 关联文档：[API.md](./API.md) · [DESIGN_SYSTEM.md](./DESIGN_SYSTEM.md) · [OWNERSHIP.md](./OWNERSHIP.md) · [BENCHMARK.md](./BENCHMARK.md)

## 1. 定位与设计原则

**溯澜 NDR** 是一套面向中小型政企安全运营团队的**旁路流量分析与追踪威胁检测系统**。它不串接在业务链路中（零业务中断），通过交换机镜像口获取全流量，完成“采集 → 解析 → 检测 → 关联 → 响应 → 运营”的闭环；同时可以作为分布式探针体系的管理中心，汇总多节点流量元数据、告警与日志。

设计原则：

1. **旁路、只读、可回放**：默认只观察不拦截；回放与演示模式保证在没有真实镜像流量的环境中也能完整验证全链路。
2. **契约先行**：数据模型、REST/WS 契约、视觉规范由 t1 冻结基线；各域按契约并行实现，只做加法式扩展。
3. **显式降级，从不假装**：任何“模拟”能力（模拟防火墙、模拟采集、模拟主机操作、AI 降级、离线特征库/情报）都在 API 字段或 UI 中显式标记（`is_simulated`、`simulated`、`provider:"local/fallback"`、`degraded`），绝不把模拟结果伪装成真实执行。
4. **安全默认关闭**：真实防火墙下发、真实主机隔离/重启、远程 AI 调用、主动探测等高风险能力默认关闭；需要管理员显式开启 + 二次确认 + 审计。
5. **演示与生产同一代码路径**：Windows 本地演示模式与 Linux 生产模式共享全部业务代码，只在“操作系统特权适配层”与“配置开关”分叉。
6. **离线可用**：内置特征库、内置 GeoIP 演示段、本地启发式 AI、文件日志源与 demo 数据生成器，保证无外网环境可运行、可演示、可升级（离线包导入）。

## 2. 总体架构

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                          展示层（React + TS + Vite + ECharts）                  │
│  态势大屏 /screen/*   运营控制台（/dashboard /events /alerts /search /assets   │
│  /detection /capture /intel /ai /response /notifications /logs /distributed   │
│  /network /system /about /login）   —— 实时通道：WebSocket /api/v1/ws           │
└───────────────────────────────▲──────────────────────────────────────────────┘
                 HTTPS(9443)    │ REST /api/v1 + WS        （Linux 管理口）
┌───────────────────────────────┴──────────────────────────────────────────────┐
│                         中心（Center）· FastAPI 应用                           │
│  app/main.py 路由自装载  app/core（配置/DB/认证/审计/错误/分页/事件总线/调度器） │
│                                                                              │
│  domains/                                                                     │
│   auth · capture · detection · signatures · analytics · intel · logs          │
│   distributed · assets · search · incidents(含 alerts/correlation/chain)       │
│   dashboards · response · notifications · ai · network · system               │
│                                                                              │
│  处理流水线（后台任务/线程）：                                                   │
│  采集/回放 → 解码/分片重组 → 协议解析(HTTP/DNS/TLS/文件/PCAP) → 元数据入库      │
│     → 检测引擎并行(IDS/AV/行为/异常/情报/沙箱静态) → 告警去重 → 关联引擎         │
│     → 事件/攻击链 → 通知/播报；AI 研判（按需/缓存）；响应编排（审批/模拟/真实）    │
└───────────▲───────────────────────────────────────────┬──────────────────────┘
            │ 探针同步（HTTPS 拉命令/推数据/批次幂等）         │ 同机采集（第二物理网口镜像）
┌───────────┴─────────────────────────┐      ┌───────────▼──────────────────────┐
│ 探针（Probe Agent，Linux 可选部署）    │      │ 采集引擎（同机）                   │
│  采集 → 轻量解析 → 本地缓冲(spool)      │      │  接口选择/BPF/混杂模式/回放/演示     │
│  心跳 + 命令 + 批次上传 + 断点续传      │      │  PCAP 落盘 + 元数据 + 文件还原      │
└─────────────────────────────────────┘      └──────────────────────────────────┘
            │                                          │
            └──────────────► 存储：SQLite(默认 WAL) / PostgreSQL（可选） ◄────────┘
                             data/ (ndr.db, pcaps/, files/, signatures/, exports/, uploads/)
```

### 2.1 运行形态

| 形态 | 说明 | 默认行为 |
|---|---|---|
| **Linux 一体机（生产/演示推荐）** | 单机部署中心 + 同机采集引擎；管理口提供 HTTPS 9443；第二物理网口默认做镜像采集口 | 自动选择“非管理口且非回环”的第一块物理网卡为采集口；无镜像流量时可用回放/演示模式 |
| **Linux 中心 + 多探针（分布式）** | 中心只负责汇聚/检测/关联/运营；探针部署在分支节点 | 探针注册→心跳→配置下发→批次上传；断网本地缓冲、恢复续传、中心按 batch_id 幂等去重 |
| **Docker Compose** | 容器化一键起中心；采集容器使用 host 网络 + NET_RAW/NET_ADMIN | 数据卷挂载 data/；证书挂载 deploy/certs/ |
| **Windows 本地演示模式** | 无特权环境下的完整演示：回放 PCAP / 内置 demo 流量生成器 / 模拟采集；不启用真实抓包特权 | 默认 `NDR_DEMO_MODE=true`；网络/服务/主机特权操作显式 `simulated:true`；防火墙默认模拟；AI 可降级本地 |

### 2.2 技术栈

- **后端**：Python 3.11+（本机 3.14 验证）、FastAPI、SQLAlchemy 2（Declarative）、Pydantic 2、Uvicorn；SQLite（WAL，默认）或 PostgreSQL（`DATABASE_URL` 可切换）；无 Redis/Celery 硬依赖（进程内事件总线 + 后台调度线程/任务），保证单机一键部署。
- **解析**：自研轻量解码与协议解析（Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP、HTTP、DNS、TLS ClientHello/证书、文件还原嗅探），PCAP/PCAPNG 读写；不强制依赖 libpcap/Zeek/Suricata 二进制。
- **前端**：React 18 + TypeScript + Vite + Tailwind CSS + ECharts；大屏与运营控制台共用设计系统。
- **部署**：`install.sh`（Linux 一键）、`deploy/docker-compose.yml`、`scripts/start-windows.bat`（Windows 演示）；systemd 单元；TLS 证书自签生成。

## 3. 端到端数据流

### 3.1 采集与解析（capture，t4）

1. **接口选择**：`GET /capture/interfaces` 列出网卡；Linux 读取 `/sys/class/net` 与 `ip` 信息；默认采集口规则：**排除管理口与回环后的第一块物理网口（第二物理网口）**，无则回退到 demo 模式并显式标记 `is_simulated`。
2. **采集任务**（CaptureTask）：`mode=live|replay|demo`、BFD/BPF 过滤、快照长度、时长/包数上限；实时抓包优先 AF_PACKET 原始套接字，无权限时按配置降级为回放/演示并标记 `is_simulated=true`。
3. **PCAP 落盘**（PcapFile）：按任务/时间滚动，记录 sha256、起止时间、包数；下载与取证切片都走 PcapFile。
4. **流重组**：5 元组 + 方向聚合为 Flow（字节/包数、起止、应用协议、方向 internal/inbound/outbound/external/lateral，`unknown` 仅当源/目的 IP 缺失时；公网↔公网归 `external`；前端展示中文标签，未识别应用显示「未识别」）；HTTP 元数据写入 `Flow.metadata.http`（字段对外名 `metadata`）。
5. **协议解析**：DNS 记录（DnsRecord）、TLS 会话与 JA3/JA3S/JA4/JA4S、自签/过期/弱版本风险标记（TlsSession）、文件还原（RecoveredFile，按 HTTP 对象/邮件附件/SMB 嗅探，带大小上限与类型白名单，记录 md5/sha1/sha256）。
6. **驱动方式**：采集线程/后台任务写入事件总线（`flow.created`、`dns.created`、`tls.created`、`file.recovered` 等），检测、资产、情报、关联按需消费；数据同时落库以支撑回溯。

### 3.2 多引擎检测（detection / analytics / intel，t5、t6）

**统一告警模型**：所有引擎产出的告警写入 `alerts`（Alert），字段包含 `source`（ids/av/behavior/intel/anomaly/sandbox/correlation/manual）、`engine`、`alert_type`、MITRE 战术/技术、Kill Chain 阶段、证据（`evidence` JSON）、关联对象 id 与 `dedup_key`。

| 引擎 | 实现要点 | 默认状态 |
|---|---|---|
| IDS 规则引擎 | 内置规则 + 自定义 IdsRule（contains/regex/pcre/exact/prefix/suffix，HTTP/DNS/TLS/generic）；对 HTTP 请求行/头/体、DNS 查询名、TLS SNI、载荷模式匹配；支持 `alert/drop/pass`（旁路模式下 drop 仅语义标记） | 内置规则默认启用 |
| AV 特征引擎 | AvSignature（md5/sha1/sha256/字节模式/字符串/启发式）对还原文件扫描；文件类型/大小约束；还原后自动扫描 + 手动重扫 | 启用 |
| 行为/异常引擎 | 端口扫描、暴力破解、DNS 隧道、C2 心跳（周期性）、挖矿特征、横向移动、数据外泄等检测器；阈值可配；基线按资产统计 | 启用（阈值内置） |
| 威胁情报匹配 | 本地 IOC 库（ip/domain/url/md5/sha1/sha256/ja3/email）匹配 Flow/DNS/TLS/文件；命中更新 `hit_count` | 启用（IOC 需导入/内置 demo） |
| 沙箱适配 | 本地静态分析（字符串/PE 头/熵/可疑导入/URL 提取）+ 可选远程 API 适配；**绝不真实执行文件**；`is_simulated` 显式 | 本地静态启用 |

**告警去重**：以 `dedup_key`（规则/引擎 + 攻击者/受害者/特征）在时间窗内聚合：存在未关闭告警时 `hit_count++`、更新 `last_seen` 与证据，不重复刷屏；跨窗口或已关闭则新建。所有告警产生`alert.created`事件。

### 3.3 关联、事件与攻击链（incidents，t10）

1. **关联规则**（CorrelationRule）：条件 JSON（severity/source/alert_type/src_ip/dst_ip/asset_id/mitre 等匹配器）+ 分组键 `group_by`（如 src_ip、asset_id）+ 时间窗 `window_seconds` + 最少告警数 `min_alerts` → 生成/更新 Incident 并回填 Alert.incident_id。
2. **事件生命周期**：open → investigating → contained → resolved → closed；状态变更写 IncidentTimeline 并触发通知。
3. **攻击链**（AttackChain/Node/Edge）：按时间序列 + IP/资产关联 + MITRE 阶段对事件内告警、流量、DNS、TLS、文件、日志、IOC、响应动作构图；节点带 `phase`、`kind`、`confidence`、`is_inferred`（推断节点显式标注）；边带 `relation`（leads_to/communicates_with/downloads/…）。算法名默认 `time_ip_mitre`，可重建。
4. **告警分诊**：new → acknowledged → investigating → resolved / closed / false_positive；支持指派人、备注、标签、升级为事件。

### 3.4 响应处置（response，t11）

```
请求动作(analyst+) → 策略匹配(ResponsePolicy: approval/auto/dry_run)
  → [需要审批] pending_approval → admin 审批 → pending → running
  → 防火墙适配器 (FirewallDevice.adapter_type):
      mock / command_template / rest / webhook / ssh_cli
      mode=simulated → 模拟结果（is_simulated=true，不触达设备）
      mode=live    → 需 NDR_RESPONSE_LIVE_ENABLED=true 且设备 mode=live
  → success / failed（记录 ResponseActionLog；可重试）
  → 回滚：rollback 生成补偿动作（如 unblock_ip）并置原动作 rolled_back
```

- **支持动作**：block_ip / unblock_ip、block_domain / unblock_domain、block_url / unblock_url、block_session、isolate_host / restore_host。
- **国产防火墙适配**：华为 USG、深信服 AF、奇安信、山石、天融信、启明星辰、绿盟、华三、迪普、安恒、generic。适配器为“可配置 REST/webhook/SSH CLI 命令模板 + 字段映射”的通用编排；不内置任何厂商私有凭据；无法验证真实设备的环境一律走模拟或 mock。
- **高危主机操作**（isolate_host/restore_host）额外要求 `X-Confirm-Token`（`POST /system/confirmations` 签发，短时单次）；非 Linux 环境仅模拟。
- **默认安全姿态**：`response.live_enabled=false`、`response.require_approval=true`；策略默认 `mode=approval`、`dry_run=true`；所有动作写审计。

### 3.5 通知与播报（notifications，t11）

- **渠道**：企业微信、飞书、钉钉、通用 Webhook、邮件（SMTP）。真实发送走外呼 HTTP/SMTP；未配置或发送失败记录 Delivery（failed/retrying，指数退避重试）；限流/静默时段/去重窗口在 Route 层控制，被抑制记录 `suppressed`。
- **播报**（Broadcast）：大屏与通知中心共用的语音/文本播报队列。后端只负责生成与排队；大屏端通过 WS 订阅 `broadcast.created` 后调用浏览器 TTS 朗读（speechSynthesis）并回执 `POST /broadcasts/{id}/ack`；无 TTS 环境自动降级为文本轮播 + 提示音（mode=text/chime 或客户端降级并标注）。
- 告警/事件触发通知与播报的策略由 `NotificationRoute.match` 与系统设置（最小级别、播报开关）决定。

### 3.6 全流量回溯与 PCAP 取证（search / assets，t9）

- **统一检索**：按时间、IP、端口、协议、域名、SNI、JA3、文件名、哈希、日志关键字等在 flows/dns/tls/files/logs/alerts/iocs 中联合检索；保存搜索（SavedSearch）。
- **PCAP 取证**：对指定 flow/alert/incident 或原始 pcap + 时间窗/BPF 条件切片生成新的 PcapFile，计算 sha256，提供下载；原始包未落盘时返回 `409 PCAP_UNAVAILABLE` 并说明原因（不伪造）。
- **资产**：被动发现（从流量/日志/DNS 汇聚）+ 候选确认/忽略 + 手工/批量导入导出 + 合并；风险评分综合告警、情报命中、异常行为；**不做主动扫描/探测**。

### 3.7 AI 研判（ai，t12）

- **Provider**：OpenAI 兼容接口（任意兼容 `/chat/completions` 的服务）与本地 provider；密钥加密存储、接口不回显明文。
- **能力**：安全助手多轮会话（SSE 流式或一次性返回）、告警/事件研判（AiInsight，缓存 + input_hash）、响应建议（只给建议，不自动执行）、载荷/文件解释、IOC 解释、报告生成（日报/周报/事件报告，Markdown/JSON，支持下载）。
- **降级**：远程不可用/未配置/超时/限流时自动切换**本地规则模板引擎**，响应带 `is_fallback=true`、`provider="fallback"` 与原因；本地研判基于统计、规则、MITRE 映射和证据摘要，不编造未观测事实。
- **隐私**：`privacy_mode` 默认开启（脱敏/裁剪敏感字段）；发送上下文有 token 预算；提示注入防护（外部日志/载荷内容视为数据）；AI 输出永不直接触发响应动作。

### 3.8 日志接入（logs，t7）

- 来源：Syslog UDP/TCP（默认端口 **5514**，避免特权端口；配置可改，<1024 端口需系统权限）、HTTP 推送（token 校验）、文件（轮询/离线导入）、demo。
- 格式：auto / RFC3164 / RFC5424 / CEF / LEEF / JSON / KV；归一化到 LogEntry（event_time、host、device、vendor、severity、src/dst ip/port、user_name、action、log_type、message、raw、fields）；解析失败保留原文并标记 `parse_status=failed` 与 `parse_error`。
- 与资产/事件融合：按 IP 关联 `src_asset_id/dst_asset_id`；检测引擎可将日志事件纳入关联与攻击链节点；日志检索支持全文字段。

### 3.9 分布式探针（distributed，t8）

```
管理端：签发注册令牌(ProbeEnrollmentToken) → 探针注册(POST /probe/enroll) → 获得 node_id + node_secret
探针循环：心跳(30s, 带指标/积压) ← 中心返回 config_version 与 pending commands
          配置变更(config_version+1) → 探针拉取/确认 → 重载采集
          采集解析 → 本地 spool（SQLite/文件队列，带 seq）→ 批次上传 POST /probe/ingest/{data_type}
          断网：本地缓冲，恢复后按 seq 续传；中心按 batch_id 幂等（重复返回 duplicate）
中心：IngestBatch 记录 applied/duplicate/failed；写入中心库并进入检测/关联流水线；ProbeSyncState 记录游标
```

- **认证**：探针接口使用 `X-Probe-Id` + `X-Probe-Secret`（注册时下发，中心仅存哈希）；注册令牌一次性/可限次、可过期可吊销。
- **分工**：探针负责采集、轻量解析（flow/dns/tls/文件元数据/日志归一化/PCAP 管理），中心负责全部检测、关联、AI 与响应（探针可上报本地告警但归属节点标记 `probe_id`）。
- **批次**：`data_type ∈ flows|dns|tls|files|alerts|logs|pcap_manifest`，支持 gzip JSON；PCAP 二进制走 `POST /probe/ingest/pcap`；批次校验 `checksum_sha256`。
- **状态机**：online / offline（心跳超时 90s 判定）/ degraded（积压超阈值或时钟偏差过大）/ disabled（管理员禁用）。
- **时钟**：心跳报告 `clock_offset_ms`；中心入库时对探针记录时间以偏移校正或标记（不静默篡改证据时间）。

### 3.10 特征库与升级（signatures，t5）

- **特征包**（SignaturePackage）：`kind=ips|av`，版本、sha256、来源（builtin/upgrade/offline_import）、状态（active/inactive/rolled_back/corrupt）、规则数、manifest；同一 kind 仅一个 active。
- **升级源**（UpgradeSource）：URL/镜像、认证、代理、TLS 校验、间隔（默认 360 分钟）；仅允许 https（http 需显式允许，仅演示）。
- **流程**：check → download（限大小/超时）→ verify（sha256）→ 导入新包 → activate（同步 IdsRule/AvSignature）→ 可回滚到上一 active 版本；全程写 UpgradeHistory。
- **离线**：`POST /signatures/packages/import` 导入离线包；`POST /signatures/export` 导出；内置特征库随版本分发，无外网也可用。

### 3.11 大屏实时数据

- Dashboards 聚合 API 提供首屏快照；WS `stats.tick`（约 5s）提供增量指标与事件推送；前端按“快照 + 事件”混合更新，断线自动重连（指数退避）并在恢复后重新拉取快照。
- 大屏四个视图：总览指挥舱（KPI + 趋势 + 告警流 + 播报）、流量关系图（资产/节点拓扑 + 聚合边）、威胁地图（GeoIP 离线库，标注演示数据）、攻击链还原（最新事件链 + 时间轴播放）。

## 4. 部署拓扑

### 4.1 Linux 一体机（默认推荐）

```
               管理网络（HTTPS 9443）
 运维终端 ────────────► [ eth0 管理口 ] 溯澜 NDR 中心（FastAPI + 静态前端 + WS）
                              │  app 数据：data/（SQLite/文件/PCAP/特征包）
 业务交换机镜像口 ──────► [ eth1 采集口，无 IP、混杂模式 ] 采集引擎（默认第二物理网口）
```

- **管理面**：HTTPS **9443**（`NDR_HTTPS_PORT`），HTTP 8000 仅用于本机开发/反代；自签证书首次安装生成于 `deploy/certs/`，也支持挂载正式证书。
- **采集口选择**：默认取**第二块物理网口**（排除管理口/回环/虚拟接口）；可在 `/network` 或系统设置调整；需 root/CAP_NET_RAW；无权限时任务标记模拟或失败并给出明确错误。
- **端口**：9443（HTTPS）、8000（仅开发/http）、5514/udp+tcp（Syslog 默认，可配）、可选 25/465/587（邮件外呼，属出方向）。
- **进程**：`ndr-api`（uvicorn，systemd 管理，内置采集/调度/监听线程）；可选 `ndr-probe`（探针代理，Linux 节点）。
- **一键部署**：仓库根 `install.sh`（参数 `--docker` 走容器）；完成依赖安装、前端构建（或使用预构建 `frontend/dist`）、密钥/证书生成、systemd 安装与启动、健康检查。
- **Docker Compose**：`deploy/docker-compose.yml`，服务 `ndr-center`（9443 映射，host 网络用于采集可选，`cap_add: NET_RAW, NET_ADMIN`，挂载 `data/`、`deploy/certs/`），健康检查 `/api/v1/health`。

### 4.2 Windows 本地演示模式

- 启动：`scripts/start-windows.bat`（创建/复用 `.venv`、安装依赖、构建或复用前端 dist、启动 `uvicorn` 单进程，默认 `http://127.0.0.1:8000`，`NDR_DEMO_MODE=true`），浏览器打开 `http://127.0.0.1:8000`；`scripts/stop-windows.bat` 停止。
- 数据：`data/`（SQLite WAL）；首次启动自动建表、初始化超级管理员、内置特征库/GeoIP 演示段/演示资产与 demo 数据（受 `NDR_SEED_DEMO=true` 控制，默认开启）。
- 特权能力：真实抓包需要 Npcap+管理员，未满足时采集自动进入回放/演示模式；网卡/路由/DNS/服务/重启等操作返回 `simulated:true, executed:false` 并在 UI 显著标注「演示环境模拟」；防火墙默认为模拟模式。
- 初始管理员：`admin`。首次启动不设固定默认口令：未提供 `NDR_INITIAL_ADMIN_PASSWORD` 时生成随机强口令并写入 `<data>/initial_admin_password.txt`（0600，首次登录改密后删除；日志不打印口令），首次登录强制修改。部署时可通过环境变量注入初始口令。

### 4.3 环境变量与配置

| 变量 | 默认 | 说明 |
|---|---|---|
| `NDR_ENV` | `production` | production / development / demo |
| `NDR_DEMO_MODE` | 非 Linux 为 true | 演示模式：启用 demo 数据/模拟特权操作 |
| `NDR_DATA_DIR` | `<repo>/data` | 数据根目录（db/pcaps/files/signatures/exports/uploads） |
| `DATABASE_URL` | `sqlite:///<data>/ndr.db` | 可切 PostgreSQL |
| `NDR_SECRET_KEY` | 首次生成写入 `data/.secret` | JWT 签名与密钥加密（Fernet/HKDF 派生） |
| `NDR_HTTP_HOST` / `NDR_HTTP_PORT` | `0.0.0.0` / `8000` | 开发/反代 HTTP |
| `NDR_HTTPS_PORT` | `9443` | Linux 生产 HTTPS 端口 |
| `NDR_TLS_CERT` / `NDR_TLS_KEY` | `deploy/certs/server.crt/.key` | TLS 证书 |
| `NDR_ALLOWED_ORIGINS` | 同源 | CORS 白名单（生产仅同源） |
| `NDR_SEED_DEMO` | `true`（demo/dev） | 是否注入演示数据 |
| `NDR_CAPTURE_INTERFACE` | 空=自动第二网口 | 默认采集口 |
| `NDR_RESPONSE_LIVE_ENABLED` | `false` | 真实防火墙动作总开关 |
| `NDR_HOST_OPS_ENABLED` | `false`（非 Linux 强制模拟） | 真实主机特权操作总开关 |
| `NDR_AI_CONTEXT_MAX_TOKENS` | `6000` | AI 上下文预算 |

> 运行时可变业务配置优先存 `system_settings` 表（见 API.md 附录）；环境变量仅作为启动级/覆盖级配置。

## 5. 模块边界与目录

| 目录 | 域 | 职责 | 负责人（任务） | 依赖 |
|---|---|---|---|---|
| `backend/app/core/`, `backend/app/main.py` | core | 配置、DB、认证/RBAC、审计、错误、分页、事件总线、调度器、路由自装卸载、WS Hub、公开端点 `/api/v1/health` 与 `/api/v1/version` | architect (t2) | t1 |
| `backend/app/domains/auth/` | auth | 登录/刷新/登出、用户、API 令牌、审计查询 | architect (t2) | core |
| `backend/app/domains/capture/` | capture | 接口/采集任务/回放/解析/PCAP 库/Flow/DNS/TLS/文件 | capture-engineer (t4) | core |
| `backend/app/domains/detection/` | detection | IDS/AV 规则 CRUD、引擎开关、文件扫描、重扫 | detection-engineer (t5) | core, capture |
| `backend/app/domains/signatures/` | signatures | 特征包/升级源/升级历史/离线导入导出/激活回滚 | detection-engineer (t5) | core |
| `backend/app/domains/analytics/` | analytics | 行为/异常检测器配置、运行、基线 | analytics-engineer (t6) | core, capture |
| `backend/app/domains/intel/` | intel | IOC 库、情报查询/Provider/缓存、沙箱提交（静态/模拟） | analytics-engineer (t6) | core |
| `backend/app/domains/logs/` | logs | 日志源管理、Syslog/HTTP/文件接入、归一化、日志查询 | platform-engineer (t7) | core |
| `backend/app/domains/distributed/` | distributed | 探针管理/注册令牌/命令/批次/同步状态 + 探针面 `/probe/*` | platform-engineer (t8) | core, capture, logs |
| `backend/app/domains/assets/` | assets | 资产 CRUD/导入导出/发现候选/合并/画像 | soc-engineer (t9) | core, capture, logs |
| `backend/app/domains/search/` | search | 统一检索、保存搜索、PCAP 取证切片 | soc-engineer (t9) | core, capture, logs |
| `backend/app/domains/incidents/` | incidents | 告警、事件、时间线、评论、关联规则、攻击链 | soc-engineer (t10) | core, capture |
| `backend/app/domains/dashboards/` | dashboards | 态势聚合 API（overview/traffic/threats/topology/geo/attack-chains） | soc-engineer (t10) | core, capture |
| `backend/app/domains/response/` | response | 防火墙设备/策略/响应动作/回滚/执行日志 | ai-response-engineer (t11) | core |
| `backend/app/domains/notifications/` | notifications | 通知渠道/路由/投递/播报 | ai-response-engineer (t11) | core |
| `backend/app/domains/ai/` | ai | Provider、会话、洞察、报告、用量、本地降级 | ai-response-engineer (t12) | core |
| `backend/app/domains/network/` | network | 网卡/路由/DNS 配置（Linux 应用，非 Linux 显式模拟） | platform-engineer (t13) | core |
| `backend/app/domains/system/` | system | 系统信息、设置、GeoIP、服务管理、主机重启、确认令牌（`/health`、`/version` 由 core 提供） | platform-engineer (t13) | core |
| `backend/app/models/` | 共享契约 | 全部 SQLAlchemy 模型与枚举常量 | architect (t1，冻结) | — |
| `frontend/` | 前端 | 设计系统、大屏、控制台、登录 | frontend-engineer (t3/t15/t16/t17/t19) | t1 API/设计 |
| `deploy/`, `install.sh`, `scripts/` | 部署 | 一键部署、HTTPS 9443、Docker Compose、Windows 启动 | platform-engineer (t14) | t1/t2/t3/t13 |
| `backend/app/seeds/`, `backend/tests/test_integration*` | 演示与集成 | demo 种子、全链路冒烟 | architect (t18) | t4–t14 |
| `docs/` | 文档 | 架构、API、设计系统、归属、基准、README | architect | — |

**跨模块规则**：
- 领域模块可依赖 `app.core`、`app.models`、其他域的 **service 函数**，但 **不得**直接挂载或修改别的域的 router；HTTP 路由只能由域名下 `router.py` 导出，核心自动装载（见 OWNERSHIP.md）。
- 检测引擎的“钩子”通过事件总线消费：capture 发布事件，detection/analytics/intel 订阅；事件类型见 §6.2。
- 所有域名使用自己域目录内的 `service.py`、`schemas.py` 等文件；跨域共享的纯工具放 `app/core/utils/`（由 t2 维护）。

## 6. 核心运行机制

### 6.1 请求生命周期

```
HTTP(S) → Uvicorn → 中间件（Request-ID、CORS、访问日志/审计补充、限流）
 → 依赖（get_db → get_current_user：JWT 或 API Token → RBAC/Scope 校验）
 → 域 router → service（SQLAlchemy 事务）→ 统一响应
 → 异常：AppError → {error:{code,message,details,request_id}}；未捕获 → 500 INTERNAL_ERROR（不泄漏堆栈）
 → 写操作：同事务写 audit_logs；提交后发布事件（event_bus.publish）
```

### 6.2 事件总线与 WebSocket 事件

进程内事件总线（`app.core.events`）发布/订阅，WS Hub 将事件按 topic 推送给已连接客户端；事件类型契约（下游可增补，不可改名）：

| 事件 type | topic | 触发 | 主要 data |
|---|---|---|---|
| `alert.created` / `alert.updated` | alerts | 检测/关联/分诊 | `{id, alert_uid, severity, status, source, title, src_ip, dst_ip, incident_id, created_at}` |
| `incident.created` / `incident.updated` | incidents | 关联/人工 | `{id, incident_uid, title, severity, status, attack_type, alert_count, updated_at}` |
| `incident.timeline` | incidents | 时间线新增 | `{incident_id, entry:{id, event_type, title, event_time}}` |
| `attack_chain.updated` | incidents | 攻击链重建 | `{incident_id, chain_id, chain_uid}` |
| `broadcast.created` / `broadcast.updated` | broadcasts | 播报队列 | `{id, broadcast_uid, text, tts_text, priority, mode, status, created_at}` |
| `probe.status` | probes | 心跳/离线判定/配置变更 | `{node_id, name, status, backlog_count, cpu_usage, last_heartbeat_at}` |
| `probe.command` | probes | 命令下发/完成 | `{node_id, command_id, command, status}` |
| `capture.status` | capture | 采集任务状态 | `{task_id, status, packets_captured, bytes_captured, alerts_generated, last_error}` |
| `response.updated` | responses | 响应动作状态 | `{id, action_uid, action_type, target_value, status, is_simulated, dry_run}` |
| `notification.delivery` | notifications | 投递结果 | `{id, channel_id, event_type, status, ref_type, ref_id}` |
| `ai.insight` / `ai.report` | ai | 研判/报告完成 | `{id, kind, ref_type, ref_id, is_fallback}` / `{id, report_uid, status}` |
| `stats.tick` | stats | 约 5s 定时 | `{alerts_last_hour, active_incidents, probes_online, flows_per_sec, generated_at}` |
| `signature.updated` | signatures | 特征包激活/回滚 | `{kind, version, package_id}` |
| `log.source.status` | logs | 日志源状态 | `{source_id, name, status, received_count}` |

WS 协议详见 API.md §19。

### 6.3 后台任务（调度器，`app.core.scheduler`）

| 任务 | 周期 | 说明 | 负责域 |
|---|---|---|---|
| 关联扫描 | 10–30s / 事件触发 | 运行启用的关联规则，窗口聚合 | incidents (t10) |
| 探针离线看门狗 | 15s | 心跳超时→offline/degraded，写时间线/审计/事件 | distributed (t8) |
| 特征库自动升级 | 按 UpgradeSource.interval_minutes | 到期检查/下载/校验/激活 | signatures (t5) |
| 通知投递重试 | 30s | 重试 failed/retrying，指数退避 | notifications (t11) |
| 数据保留清理 | 1h | 按 retention.* 清理过期元数据/文件/PCAP | core/system（t13 提供设置） |
| 播报过期 | 60s | 过期未播报标记 expired | notifications (t11) |
| AI 报告定时（可选） | 每日/每周 | 生成日报/周报（无远程 AI 时本地降级） | ai (t12) |
| GeoIP 演示数据检查 | 启动时 | 无地理记录时载入内置演示段 | system (t13) |
| demo 流量生成（演示模式） | 可配（默认关闭或仅 demo） | 生成合成流量/告警以驱动大屏 | t18 种子/演示 |

### 6.4 调度与并发

- 采集线程、日志监听、调度器线程与 FastAPI 请求线程共享 `SessionLocal` 工厂；每线程/请求独立 Session；SQLite 使用 WAL + `busy_timeout`，写事务短小；PostgreSQL 使用连接池。
- 后台任务对单实例加进程内锁，避免重入；事件总线通过线程安全队列分发，慢消费者不阻塞采集。
- 解析/采集线程不得抛未捕获异常导致进程退出；错误写入任务/源状态并发布状态事件。

## 7. 数据模型与存储

- **ORM**：SQLAlchemy 2 Declarative（`backend/app/models/`，t1 冻结）；所有表在 `Base.metadata`，启动时 `create_all`（轻量 schema 演进：新增列用轻量迁移工具/兼容处理，不破坏既有数据）。
- **时间**：DB 存 UTC（`DateTime(timezone=True)`），API 输出 ISO-8601 UTC `Z`；前端按浏览器时区显示。
- **JSON 字段**：SQLite 存 TEXT、PostgreSQL 存 JSONB（`JSON` 类型自动适配）；JSON 字段仅用于灵活扩展，检索高频字段建独立列与索引。
- **主要数据域**：认证与审计（users/refresh_tokens/api_tokens/audit_logs）；资产（assets/asset_discovery_candidates）；流量（capture_tasks/pcap_files/flows/dns_records/tls_sessions/recovered_files）；告警与事件（alerts/incidents/incident_comments/incident_timeline/correlation_rules/attack_chains/nodes/edges）；情报（iocs/intel_providers/intel_cache/intel_queries/sandbox_submissions）；特征（ids_rules/av_signatures/signature_packages/upgrade_sources/upgrade_history）；响应（firewall_devices/response_policies/response_actions/response_action_logs）；通知（notification_channels/routes/deliveries/broadcasts）；日志（log_sources/log_entries）；分布式（probe_nodes/probe_enrollment_tokens/probe_commands/ingest_batches/probe_sync_states）；AI（ai_providers/conversations/messages/insights/reports/usage）；系统（system_settings/geoip_records/saved_searches/confirmation_tokens/network_interfaces/static_routes）。
- **目录**：`data/ndr.db`（+ -wal/-shm）、`data/pcaps/`、`data/files/`（还原文件，只读隔离区 `data/files/quarantine/` 可选）、`data/signatures/`（包文件+校验）、`data/exports/`（报告/检索导出）、`data/uploads/`（临时上传，定期清理）。
- **保留策略**：`retention.*` 设置（默认 flow 30 天、pcap 7 天、log 30 天、alert 180 天、file 30 天、audit 180 天）；清理任务只删除过期数据与孤儿文件；被事件/告警引用的证据文件在删除前检查引用。
- **大小限制**：单 PCAP 上传/切片上限、还原文件最大字节数、JSON 请求体上限（默认 10MB，探针批次可配 50MB）、解压炸弹防护（gzip 流式上限、zip 解压后上限）。

## 8. 能力与安全边界（必须显式遵守）

| 边界 | 规定 | API/数据体现 |
|---|---|---|
| **沙箱不真实执行恶意文件** | 沙箱仅做静态分析（本地）或调用外部 API（如配置）；不启动样本、不提供“动态运行”能力；演示时用静态结果 + `is_simulated=true` | SandboxSubmission.engine ∈ local_static/remote_api/simulated；`is_simulated`；报告标注 |
| **防火墙适配器 + 模拟模式** | 所有设备默认 `mode=simulated`、`is_simulated=true`；真实下发需：环境 `NDR_RESPONSE_LIVE_ENABLED=true` + 设备 `mode=live` + 动作审批 + 审计；live 动作永远需要管理员审批（策略 auto 也只能在审批通过后执行或对已批准策略；默认需审批） | FirewallDevice.mode/is_simulated；ResponseAction.is_simulated/dry_run；ResponseActionLog；`response.live_enabled=false` |
| **AI 可降级** | 未配置/超时/限流/错误 → 本地规则模板引擎，`is_fallback=true`、`provider="fallback"`；AI 只给建议不自动执行任何动作；隐私模式默认开启 | AiInsight/报告/消息字段；`/ai/status.degraded`；response_suggestions 标记 `requires_confirmation:true` |
| **特征库/日志可离线** | 内置特征库与离线导入；日志支持文件源/本地上传/demo，不依赖外网；升级失败保留当前 active 版本 | SignaturePackage.source；UpgradeHistory；LogSource.source_type=file/http/demo |
| **Linux 特权操作在非 Linux 显式模拟** | 非 Linux 上：采集无原始套接字→回放/演示；网卡/路由/DNS/服务重启/主机隔离/重启一律不执行真实系统调用，返回 `simulated:true, executed:false` 并写清晰说明；需要时返回 409 UNSUPPORTED_PLATFORM（仅对真实下发请求） | `/system/info.features`；`/network/*`、`/system/services/*`、`/response/actions` 的 simulated 字段 |
| **高危操作二次确认** | 真实主机操作（isolate/restore、reboot、service restart、network apply）需 `X-Confirm-Token`（`POST /system/confirmations`，TTL 120s，单次使用）；审批与执行写审计 | ConfirmationToken；AuditLog |
| **无主动攻击行为** | 不做主动扫描/爆破/漏洞利用/凭据窃取；不执行样本；不接管目标主机；资产发现仅被动；回放流量仅本地解析 | 全文与 README 声明；代码审查项 |
| **默认凭据与首次登录** | 默认管理员首次登录强制改密；生产安装时生成随机密码；JWT/API 密钥/设备密码加密存储、日志与响应脱敏 | User.must_change_password；API 返回脱敏 |
| **出站请求安全** | AI/通知/升级/防火墙出站目标由管理员配置；超时/大小上限；TLS 校验默认开启；升级包仅接受 sha256 校验通过的包；配置的 URL 不自动跟随到内网元数据地址 | UpgradeSource.verify_tls；FirewallDevice.verify_tls；超时 |
| **审计** | 所有写操作、登录/失败登录、审批/响应/回滚、权限变更、危险操作、离线导入、升级记录审计（含 request_id、ip、outcome） | AuditLog |
| **不伪造证据** | 采集不可用→明确报错/标记模拟；PCAP 不存在→409 PCAP_UNAVAILABLE；GeoIP 缺失→返回 unknown/degraded 标记；AI 失败→降级标记 | API 错误码；degraded/simulated 字段 |

## 9. 需求追踪矩阵（17 项）

| # | 需求 | 主要落点（域/端点/模型/页面） | 任务 | 验收要点 |
|---|---|---|---|---|
| R1 | 旁路镜像全流量采集 | capture：`/capture/interfaces|tasks|replay`；CaptureTask、PcapFile；`/capture` 页；Linux 第二网口默认采集 + 回放/demo | t4, t14 | 真实/回放/demo 三种模式可启动停止；PCAP 落盘；无权限显式降级；第二网口自动选择 |
| R2 | 深度协议解析 | capture：Flow/DnsRecord/TlsSession/RecoveredFile；`/capture/flows|dns|tls|files`；`/search` 页 | t4 | HTTP/DNS/TLS/JA3/JA4/证书/文件还原字段完整；PCAP 重放可复现 |
| R3 | 多引擎威胁检测 | detection + analytics + intel + signatures：IDS/AV/行为/异常/IOC/沙箱静态；Alert | t5, t6 | 6 类引擎均可触发告警并带证据/MITRE；规则与特征可增删改；去重生效 |
| R4 | 事件关联与攻击链 | incidents：`/alerts`、`/incidents`、`/correlation-rules`、`/attack-chains`；Incident/Timeline/AttackChain；`/events` 页 | t10 | 关联规则生成事件；攻击链节点/边完整且推断节点标记；时间线可追溯 |
| R5 | 全流量回溯 | search：`/search`、`/collections` 风格查询、保存搜索；Flow/DNS/TLS/文件/日志 | t9 | 多条件/全文联合检索分页正确；保存搜索可用；大屏/控制台回溯跳转 |
| R6 | PCAP 取证 | `/search/pcap/extract`、`/capture/pcaps/*`、`/capture/flows/{id}/pcap`；PcapFile；`/search` 页取证面板 | t4, t9 | 按 flow/alert/incident/时间窗切片导出；sha256 校验；包数/大小正确；无包时明确 409 |
| R7 | 响应处置与国产防火墙联动 | response：`/response/firewalls|policies|actions`；FirewallDevice/ResponsePolicy/ResponseAction；`/response` 页；11 厂商 | t11 | 审批→执行→回滚闭环；模拟默认；live 需显式开启；动作与结果日志可审计；高危要求确认令牌 |
| R8 | 资产与日志融合分析 | assets + logs：`/assets/*`、`/logs/*`；资产画像含告警/事件/日志/流量；LogSource/LogEntry | t7, t9 | 被动发现候选确认；导入导出；日志多格式归一；IP 自动关联资产；事件关联日志 |
| R9 | AI 研判 | ai：`/ai/providers|conversations|insights|reports|usage`；AiInsight/AiReport；`/ai`、`/reports` 页 | t12 | 远程 Provider 可配置/测试；不可用时本地降级并标记；研判/报告/助手可用；不自动执行动作 |
| R10 | 告警播报 | notifications：`/notifications/*`、`/broadcasts/*`；5 类渠道 + Broadcast；WS 推送；大屏播报组件 | t11, t15 | 渠道测试/路由/限流/去重/静默；播报队列与 ACK；大屏 TTS 降级文本 |
| R11 | 分布式部署 | distributed：`/distributed/*` + `/probe/*`；ProbeNode/IngestBatch/SyncState；`/distributed` 页 | t8 | 注册→心跳→配置下发→命令→批次幂等→断点续传；离线判定；去重计数 |
| R12 | 一键部署 | `install.sh`、`deploy/docker-compose.yml`、`scripts/start-windows.bat`；HTTPS 9443；版本注入 | t14 | Linux 一键启动并通过健康检查；Compose 可用；Windows 演示可一键启动 |
| R13 | 特征库自动升级 | signatures：`/signatures/*`；SignaturePackage/UpgradeSource/UpgradeHistory；`/detection?tab=upgrade` | t5 | 定时检查/下载/校验/激活/回滚；离线导入导出；校验失败不激活 |
| R14 | 态势大屏 | dashboards + 前端 `/screen/overview|topology|geo|attack-chain`；WS stats.tick | t10, t15 | 四屏数据真实来自后端；实时刷新；1920×1080 可读；异常/空数据有明确态 |
| R15 | 综合运营控制台 | 前端全部控制台路由（见 DESIGN_SYSTEM.md）；各域 API | t16, t17, t19 | 路由/权限/交互/错误态齐全；核心流程（告警→事件→响应；资产→检索；AI→报告）可走通 |
| R16 | 认证与安全 | auth + core：JWT/refresh 轮换、RBAC、API Token、审计、限流、改密/锁定；HTTPS 9443 | t2, t14 | 未授权 401/越权 403；RBAC 矩阵生效；审计覆盖写操作；首次登录强改密；限流 |
| R17 | 测试与运维交付 | `tests/`（每域 + 集成）、`/health`、`/version`、README、演示种子（t18）、质量报告（t20） | 全员, t18, t20, t21 | 测试可重复运行；全链路冒烟通过；文档与实现一致；README 可照做部署 |

> 17 项需求覆盖团队目标全句：采集/解析（R1–R2）、多引擎检测（R3）、关联与攻击链（R4）、全流量回溯（R5）、PCAP 取证（R6）、响应与国产防火墙（R7）、资产与日志（R8）、AI（R9）、播报（R10）、分布式（R11）、一键部署（R12）、特征库升级（R13）、大屏与控制台（R14–R15）、安全与交付（R16–R17）。

## 10. 非功能与运维

- **可观测**：`GET /api/v1/health`（无鉴权，DB/调度器/采集/事件总线组件状态，降级返回 status=degraded，DB 不可用 503）、`GET /api/v1/version`、结构化日志（JSON 行，含 request_id）、审计日志。默认不引入 Prometheus 重度依赖，关键计数可在 `/system/info` 或 dashboards 读取。
- **性能目标（演示规模）**：回放 1–5 万包/秒级解析在单机可交互；API 列表 P95 < 500ms（SQLite 演示数据量）；大屏首屏 < 2s；检索受时间范围与分页限制（默认最近 24h，最大跨度 90 天，可通过 `start/end` 调整，避免全表扫描）。
- **数据量保护**：列表接口强制分页并限制 `page_size≤200`；大字段（raw/evidence/日志 message）在列表接口可裁剪；导出/报告写文件并限流；探针批次限大小。
- **错误处理**：统一 `AppError` 与错误码；外部依赖失败（通知/AI/升级/防火墙）不级联为 500，而是记录状态并返回可解释错误/降级结果。
- **测试**：`backend/tests/` 按域测试 + `backend/tests/test_integration*` 全链路；Windows 无 pytest 时可安装 pytest 或使用内置轻量运行器（t2 决定），保证 `python -m pytest` 可用。
- **README**：根 README 覆盖功能、架构、一键部署（Linux/Compose/Windows）、默认账号与首次改密、演示流程、配置、安全边界、测试、目录结构、FAQ。

## 11. 关键设计决策记录（ADR 摘要）

| 决策 | 理由 |
|---|---|
| 单进程 FastAPI + 进程内事件总线/调度器，而非引入 Redis/Celery | 一键部署、Windows 演示零外部依赖；演示规模足够；接口契约不绑定消息队列，未来可替换 |
| SQLite 默认 + PostgreSQL 可选 | Windows 演示“解压即用”；生产可扩展；ORM 屏蔽差异（JSON/时区统一处理） |
| 自带轻量解析引擎而非依赖 Zeek/Suricata | 离线可部署、Windows 可运行、可控制检测证据结构；通过特征/规则兼容思路借鉴 Suricata/Zeek 概念（见 BENCHMARK.md） |
| 所有模拟能力显式字段化 | 安全产品诚信底线：模拟结果绝不能被误当作真实拦截/真实执行/真实封禁 |
| 真实响应默认关闭 + 审批 + 回滚 | 旁路系统无拦截能力时仍能“处置”，但必须防误封/误隔离；适配器模板化支持国产防火墙 |
| AI 本地降级模板引擎 | 无外网/无 Key 也能演示研判与报告；AI 建议与执行解耦 |
| 前端同仓、后端托管 `frontend/dist` | 单端口 9443 同时提供页面/API/WS，简化部署与证书 |
| 领域 router 自动装载 | 多成员并行开发零冲突；契约固定 `app/domains/<module>/router.py: router` |

## 12. 后续演进（非本期范围）

- 真实 Zeek/Suricata 传感器输出接入（通过文件/Syslog 适配）；PostgreSQL 分区表与 TimescaleDB；Elasticsearch/OpenSearch 冷热分层；多租户；SOAR 剧本；真实防火墙厂商 API 的逐一联调（需设备环境）；探针自动升级；SAML/OIDC 单点登录。
