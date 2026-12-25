# 溯澜 NDR 前端联调与视觉走查报告（UI_QA）

> 任务：T19 前后端全量联调、视觉走查与前端收尾  
> 日期：2026-12-14 ~ 2026-12-15（Asia/Shanghai）  
> 环境：Windows 11 / Python 3.14.3 / Node.js / Chromium 无头浏览器（由调试面板驱动）  
> 后端：`uvicorn app.main:app --host 127.0.0.1 --port 8000`（真实后端 + SQLite `data/ndr.db` 演示种子）  
> 前端：`npm run dev -- --host 127.0.0.1 --port 5173`（Vite 代理 `/api` 与 `/ws` 到 8000）  

## 1. 结论摘要

| 项目 | 结果 |
| --- | --- |
| 路由覆盖 | 27 条路由（4 态大屏 + 23 个控制台页面，含 3 个详情路由 + `/system/host`）全部真实渲染；`/dashboard`、`/capture` 已由占位页替换为真实业务页 |
| 类型检查 | `npx tsc --noEmit` 通过（exit 0） |
| 单元测试 | `npx vitest run`：15 个测试文件 / 123 个用例全部通过 |
| 生产构建 | `rm -rf dist && npm run build` 通过（exit 0）；主包 1,529.99 kB（gzip 416.71 kB），ECharts 分包 770.32 kB |
| 视觉走查 | 登录页、总览大屏、拓扑、地理态势、攻击链、控制台总览/采集在 1920×1080 与 1440×900 下截图；`overflowX = 0`，无破版 |
| 本轮修复 | 7 项（含 2 个功能性缺陷：401 引导、严重级环形图百分比；1 个时间范围参数缺陷；采集任务表单、采集 API/页面补齐） |
| 最小后端适配 | 无（后端契约已满足前端需求；仅在验收备注中记录演示种子 GeoIP 未覆盖 45.83.220.66 的现象） |
| 未闭环/遗留 | 主 JS 包体积告警（无路由级懒加载）、GeoIP 缺失态在演示种子下恒显示、无头浏览器无法验证真实音频输出（详见 §7） |

## 2. 本轮实现补全（原占位页）

### 2.1 控制台总览 `/dashboard`
- `frontend/src/pages/dashboard/DashboardPage.tsx`：接入 `GET /api/v1/dashboards/overview?window=`（T78 起缺省为 `realtime` 实时窗口/最近 60 秒、约 3 秒轮询；`5m/15m/30m` 短时窗口 15 秒轮询；`1h/6h/24h/7d/30d` 历史窗口按 30 秒轮询，详见 §14）与 `GET /api/v1/system/services`。
- 6 张 KPI 卡：告警总数、活跃事件、采集流量、风险资产、在线探针、失陷文件；实时条展示 WS 连接状态及 `stats.tick` 的 near-1h 告警数/活跃事件/在线探针/流速率/推送时间。
- 图表与列表：告警与事件趋势（柱+线）、严重级分布环形图（点击下钻 `/alerts?severity=`）、攻击来源 Top、告警类型 Top、系统健康（数据库/采集/调度器/实时通道/WS 连接数/后端服务及模拟标签）、最新告警、重点事件、Top 风险资产，行点击分别进入 `/alerts/:id`、`/events/:id`、`/assets/:id`。
- 实时性：订阅 `stats.tick` 更新实时条；订阅 `alert.*` / `incident.*` / `attack_chain.updated` / `capture.status`，900ms 去抖后失效查询；接入失败时显示 `OpsErrorBanner` 并保留上一次成功快照。

### 2.2 采集与解析 `/capture`
- `frontend/src/pages/capture/`：`CapturePage.tsx` + 7 个页签 `TasksTab` / `InterfacesTab` / `PcapsTab` / `FlowsTab` / `DnsTab` / `TlsTab` / `FilesTab`，以及 `captureUtils.ts`。
- 顶部 4 张统计卡（会话流总数、PCAP 文件、DNS/TLS/还原文件、运行中任务）来自 `GET /api/v1/capture/stats`；支持 `?tab=tasks|interfaces|pcaps|flows|dns|tls|files` 深链。
- 采集任务：新建 Modal（演示/旁路/回放模式、网卡、BPF、包上限、时长上限、立即启动；仅回放模式显示回放倍速）、快速回放 PCAP、删除确认、状态过滤；非回放模式隐藏倍速字段。
- 接口：只读网卡卡片与采集候选标识，说明 live 模式在非 Linux 环境会降级模拟。
- PCAP 库：上传（multipart）、下载、删除、回放（需 analyst+）。
- 会话流：时间窗/协议/应用/方向/告警过滤 + 行点击详情 Drawer（协议元数据 JSON、下载会话 PCAP、跳转全流量回溯检索）。
- DNS / TLS / 还原文件：服务端分页 + 各维度过滤 + 行详情 Drawer；文件下载按后端要求仅 analyst+ 可用（viewer 按钮禁用并提示）。
- 权限：viewer 只读 Banner；写操作按钮（新建任务/回放/上传/删除/文件下载）按角色禁用；后端 403/409 统一以 `errorMessage` 展示。
- `frontend/src/api/ops/capture.ts`：补齐 stats/interfaces/tasks/CRUD/replay/pcaps/flows/dns/tls/files 与下载方法及类型。

## 3. 页面可达性与联调结果（1920×1080，管理员 + 只读账号）

判定口径：真实后端数据加载完成（`role=alert` 数量、正文是否含错误态、`documentElement.scrollWidth - innerWidth`）。

| 路由 | 关键验证 | 结果 |
| --- | --- | --- |
| `/login` | 表单登录、错误提示、记住用户名、版本号、1440/1920 截图 | 通过 |
| `/screen/overview` | KPI/趋势/分布/实时告警/风险资产/事件轮播，1920 与 1440 截图 | 通过（溢出 0） |
| `/screen/topology` | 访问关系图（12 节点/10 关系）、风险节点、流量 Top，双视口截图 | 通过（溢出 0） |
| `/screen/geo` | 离线 SVG 世界地图、GeoIP 缺失降级卡片、未知位置、演示数据标识，双视口截图 | 通过（溢出 0；降级态见 §7） |
| `/screen/attack-chain` | 事件选择、Kill Chain 泳道、路径图、节点证据、时间线、事件工作台联动，双视口截图 | 通过（溢出 0） |
| `/dashboard` | 真实数据 + WS 实时刷新 + 断线重连 + 1440/1920 截图 | 通过 |
| `/capture` | 7 页签巡检、新建任务表单校验、flows 时间范围修复、viewer 只读门控、详情 Drawer | 通过 |
| `/detection` | 5 页签巡检（检测概览/IDS 规则/AV 特征/特征库升级/检测引擎） | 通过 |
| `/events`、`/events/1` | 列表与详情（概览/关联告警/攻击链/时间线/评论），攻击链大屏反向跳转 | 通过 |
| `/alerts`、`/alerts/1` | 列表筛选与详情；实时创建/删除告警后计数与列表同步 | 通过 |
| `/search` | 全流量回溯检索页、筛选与空态 | 通过 |
| `/assets`、`/assets/1` | 列表与详情（画像、关联告警/流量） | 通过 |
| `/intel` | 5 页签（IOC 库/情报查询/查询记录/情报源配置/沙箱分析）降级标注 | 通过 |
| `/ai` | AI 对话（SSE 流式、本地降级引擎）、研判洞察（置信度 0–1 归一化）、服务商、用量 | 通过 |
| `/reports` | 报告中心空态/列表 | 通过 |
| `/response` | 动作/策略/防火墙设备/厂商支持矩阵；测试/新建/删除模拟设备；`simulated` 标识 | 通过 |
| `/notifications` | 渠道/路由/投递/播报 4 页签；语音开关与静默时段 | 通过 |
| `/logs` | 日志接入与条目浏览 | 通过 |
| `/distributed` | 5 页签（概览/节点/命令/批次/注册令牌） | 通过 |
| `/network` | 网卡/静态路由/DNS 三页签，演练预览 + 428 确认令牌流程 | 通过 |
| `/system/host` | 主机实时监控：CPU/每核心/趋势/网络/磁盘/进程/传感器/能力，2 秒串行轮询、暂停、时间窗、错误保留旧数据 | 通过 |
| `/system` | 设置（分类/密钥掩码）/系统服务（模拟）/主机重启（确认令牌）/GeoIP 四页签 | 通过 |
| `/system/users` | 管理员可见用户与令牌管理；viewer 访问显示 403 无权限页 | 通过 |
| `/system/audit` | 管理员可见审计日志；其余角色进入 403 页 | 通过 |
| `/about` | 版本信息（GET `/version` 回退前端构建版本）、能力开关、平台信息 | 通过 |
| 未知路径 | 404 页面（返回控制台/进入态势大屏入口） | 通过 |

说明：`/detection`、`/intel`、`/response`、`/notifications`、`/distributed`、`/network`、`/system`、`/ai`、`/system/host` 的深度交互已在各自开发任务中逐项验证（规则导入校验、IOC 批量导入/查询降级、响应动作审批/回放模拟、AI SSE 降级、主机监控暂停/失败保留等）；本轮重新全量巡检了可达性、真实数据加载、无未捕获错误与无横向溢出。

## 4. 关键流程与缺陷修复

### 4.1 401 会话引导（功能性缺陷，已修复）
- 现象：localStorage 中 access token 失效但 refresh token 仍有效时刷新任意控制台页面，进入 `BOOT FAILED 无法连接后端服务 … 令牌无效` 启动失败页，既不刷新令牌也不跳转登录页。
- 根因：`authApi.me()` 使用 `retryOn401: false`，且 `apiFetch` 明确排除 `/auth/` 路径；`runBootstrap` 遇到 401 未尝试单飞刷新。
- 修复：`frontend/src/stores/auth.ts` 新增 `statusOf(err)`；`runBootstrap` 在 `/auth/me` 返回 401 时调用 `refreshSession()` 并重试 `/auth/me`；刷新成功 → `authenticated`；重试仍 401 或刷新 401/403 清空令牌 → `anonymous` → 跳转 `/login?next=...`；网络异常/5xx 保留令牌并进入 `error` 状态（可由启动失败页重试）。
- 回归测试：新增 `frontend/src/stores/auth.test.ts` 4 个用例（401→刷新成功→authenticated；刷新 401→清空令牌 anonymous；503→error 保留令牌；刷新网络异常→error 保留令牌）。
- 浏览器复验：注入无效令牌后访问 `/alerts`，自动跳转 `/login?next=%2Falerts`，`tj.auth.tokens = null`；未登录访问 `/capture?tab=tasks` 同样被守卫拦截并登录后回到原地址。

### 4.2 严重级环形图百分比（显示缺陷，已修复）
- 现象：`/dashboard` 与 `/screen/overview` 的严重级分布图例显示 `高 17 0.8% / 中 4 0.2%`。
- 根因：`frontend/src/charts/SeverityDonut.tsx` 把 0–1 比例 `pct` 传给按百分数处理的 `formatPercent`。
- 修复：改为 `formatPercent(pct * 100, 1)`；复验显示 `高 17 81.0%`、`中 4 19.0%`（创建 1 条严重告警时显示 `严重 1 4.5%`）。

### 4.3 采集会话流时间范围校验（功能性缺陷，已修复）
- 现象：`/capture?tab=flows` 报错 `会话流加载失败：时间范围不得超过 90 天 VALIDATION_ERROR`。
- 根因：`frontend/src/pages/capture/captureUtils.ts` 的 `recentRangeIso(days)` 按天计算，但 FlowsTab 传入 `24 * 7`（意图为小时），DNS/TLS/Files 传入小时数被当成天数。
- 修复：统一为小时语义 `recentRangeIso(hours = 24 * 7, now = new Date())`，内部按 `hours * 3_600_000` 计算；复验 flows 返回 34 条、分页正常、详情 Drawer 正常。

### 4.4 采集任务表单（体验修复）
- `frontend/src/pages/capture/TasksTab.tsx`：非回放模式不再显示禁用的「回放倍速」字段，按模式切换两列/三列栅格；文案 `Bpf` → `BPF`。空名称提交在表单内显示「请填写任务名称」，不写库。

### 4.5 WebSocket 实时推送与断线重连
- 实时推送：管理员在 `/dashboard` 保持页面打开，通过 API 创建严重级告警（id=22，`C2 通信`，`203.0.113.199 → 10.10.1.21`）：约 1 秒内（900ms 去抖）KPI 变为 `告警总数 22 / 严重 1`，实时条显示 `近 1h 告警 1`、`推送于 刚刚`，最新告警列表首行出现该告警；删除该告警后又自动恢复为 21 条、严重 0。证据：`output/capture/t19-ws-realtime-dashboard-1920.png`。
- 断线重连：在 `/screen/overview` 停止后端进程（pid 732）后约 3 秒，页脚实时状态变为 `实时通道重连中`（金色），页面出现请求失败 toast 但保留已有画面；重启后端（pid 41724）后约 14 秒内 WebSocket 自动重连成功，状态恢复 `实时通道正常`，无需刷新页面。
- 说明：Vite 开发代理在后端离线时对 HTTP 返回 500，导致 toast 显示 `HTTP 500`；生产 nginx 环境将返回 502/503，属代理层差异，不影响重连逻辑。

### 4.6 权限与守卫
- 路由守卫：未登录访问受限路由 → `/login?next=...`，登录后回跳原地址。
- 403：viewer 访问 `/system/users`（仅 admin）渲染 `403 · FORBIDDEN 此门不对当前角色开启` 页面，含当前角色/所需角色说明、返回总览与切换账号入口；证据：`output/capture/t19-forbidden-403-viewer-1920.png`。
- 只读角色：`/capture` 顶部只读提示 Banner，所有写操作按钮 `disabled`（新建采集任务、快速回放、删除、上传 PCAP、文件下载等）；viewer 仍可浏览与下载 PCAP。证据：`output/capture/t19-capture-tasks-1920.png` 等。

### 4.7 语音播报开关与版本号
- 顶栏语音按钮默认 `语音关`（`aria-label=开启语音播报`，`aria-pressed=false`，默认静音）；点击后变为 `语音开`（`aria-label=静音语音播报`，`aria-pressed=true`），持久化键 `tj.ui.broadcastMuted=false`；再次点击恢复静音并写回 `true`。
- 登录页与大屏/控制台页脚均显示版本号 `v1.0.0`，与 `GET /version` 及前端构建版本一致（`/about` 页核对）。
- 限制：无头浏览器环境无法试听真实语音输出；本轮验证了开关状态、持久化及播报页联动门控，实际 TTS 音色取决于浏览器/操作系统语音。

### 4.8 视觉走查（1440×900 与 1920×1080）
以下截图均由本轮真实环境采集（`output/capture/`）：

| 页面 | 1920×1080 | 1440×900 |
| --- | --- | --- |
| 登录页 | `t19-login-1920.png` | `t19-login-1440.png` |
| 总览大屏 | `t19-screen-overview-1920.png` | `t19-screen-overview-1440.png` |
| 网络拓扑大屏 | `t19-screen-topology-1920.png` | `t19-screen-topology-1440.png` |
| 地理态势大屏 | `t19-screen-geo-1920.png` | `t19-screen-geo-1440.png` |
| 攻击链大屏 | `t19-screen-attack-chain-1920.png` | `t19-screen-attack-chain-1440.png` |
| 控制台总览 | `t19-dashboard-1920.png`、`t19-ws-realtime-dashboard-1920.png` | `t19-dashboard-1440.png` |
| 采集与解析 | `t19-capture-tasks-1920.png`、`t19-capture-flows-1920.png`、`t19-capture-new-task-modal-1920.png` | `t19-capture-tasks-1440.png`、`t19-capture-flows-1440.png` |
| 403 无权限页 | `t19-forbidden-403-viewer-1920.png` | — |

走查结论：
- 所有被测页面在 1440×900 与 1920×1080 下 `documentElement.scrollWidth - innerWidth = 0`；大屏四页在 1440 下摘要/图表/侧栏完整，无裁切或重叠；登录页双视口均居中且底部版本号可见。
- 视觉语言保持「玄青曜黑 × 东方赛博」：罗盘/星图标识、玻璃拟态面板、青色主操作与金色演示数据徽标、朱砂/琥珀/金色严重级语义色、告警脉冲与实时通道状态点；未出现默认 Admin 模板外观。

## 5. 验收命令与结果

| 命令（工作目录 `frontend`） | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；15 个测试文件，123 个用例通过（含新增 `src/stores/auth.test.ts` 4 例） |
| `rm -rf dist && npm run build` | exit 0；`index.html 1.04 kB`、`index-CdcEic1n.css 79.61 kB (gzip 14.15 kB)`、`query-CbbixuB7.js 93.96 kB`、`react-BBHkU6wC.js 208.64 kB`、`echarts-L-y0z4Mh.js 770.32 kB`、`index-BrtCxaoc.js 1,529.99 kB (gzip 416.71 kB)` |

## 6. 本轮改动文件

- `frontend/src/pages/dashboard/DashboardPage.tsx`（替换占位，真实总览页）
- `frontend/src/api/ops/capture.ts`（扩充采集 API 与类型）
- `frontend/src/pages/capture/CapturePage.tsx`、`TasksTab.tsx`、`InterfacesTab.tsx`、`PcapsTab.tsx`、`FlowsTab.tsx`、`DnsTab.tsx`、`TlsTab.tsx`、`FilesTab.tsx`、`captureUtils.ts`（新建/替换占位）
- `frontend/src/charts/SeverityDonut.tsx`（百分比缩放修复）
- `frontend/src/stores/auth.ts`（401 引导自动刷新修复）
- `frontend/src/stores/auth.test.ts`（新增 4 个回归用例）
- `docs/UI_QA.md`（本报告）

## 7. 未闭环问题、演示种子现象与限制

1. **主 JS 包体积**：`index-BrtCxaoc.js` 1,529.99 kB（gzip 416.71 kB），Vite 给出 >1500 kB 告警。当前未做路由级 `React.lazy` 拆包，首屏在中低带宽环境加载偏慢；后续可按路由分组懒加载并配置 `manualChunks`。
2. **GeoIP 演示态**：当前种子数据中 45.83.220.66 未被 6 条演示 GeoIP 记录覆盖，`/screen/geo` 按设计显示「GeoIP 缺失，暂无地图落点 / 未配置 GeoIP」降级态（`geo_source=none`），地图与未知位置面板正常；这不是前端缺陷，需补充 GeoIP 数据或对齐演示种子后即可看到落点与攻击弧线。
3. **攻击链演示种子结构**：当前演示流量仅覆盖「命令与控制」阶段（13 节点/17 边），故大屏 `/screen/attack-chain` 仅显示单阶段竖列；多阶段泳道/筛选/横向滚动逻辑已在前序任务用 9 阶段造数验证（见 `output/capture/t15-*.png`）。
4. **后端离线时代理错误码**：Vite 开发代理在后端停止时返回 HTTP 500（toast `请求失败（HTTP 500）`），生产 nginx 预期为 502/503；前端仅按统一错误处理展示，不影响恢复。
5. **告警自动联动副作用**：创建测试告警会触发后端响应策略自动生成 dry-run `block_ip` 动作及自动播报记录；本轮测试告警已删除并同步清理对应 `response_actions` / `response_action_logs` / `broadcasts` 行，恢复基线（actions 19、broadcasts 30）。
6. **审计日志**：按不可篡改原则未清理，本轮临时账号（ui_t19_admin / ui_t19_viewer / ui_t19_analyst）产生的登录、查询等审计记录保留在 `audit_logs`（共 317 条）。
7. **语音播报实际音频**：无头浏览器无法验证扬声器输出，仅验证开关状态、持久化与播报页联动；默认静音，首次开启需用户主动操作。
8. **历史遗留账号**：`ui_t15`、`ui_t15_admin`（id=2、3，`is_active=0`）为早期任务清理后保留的停用账号，不在本轮范围，未改动。
9. **环境清理**：本轮启动的后端（pid 732，重启后 41724）与 Vite（cmd 63076 / node 41288）已在收尾时停止；临时 token 文件与开发日志已删除；临时账号及 refresh_tokens 已删除，`users` 恢复为 3 行。

## 8. T48 补充验收（采集健康真实化、任务策略与运行时版本）

> 日期：2026-12-15 12:35 ~ 13:00（Asia/Shanghai）  
> 环境：Windows 11 / 后端 `uvicorn`（隔离数据目录 `output/capture/t48-tmp`，`NDR_SEED_DEMO=true`）+ Vite 5173  
> 范围：`frontend/src/**` 页面/组件/测试 + `docs/UI_QA.md`；未修改后端契约与正式 `data/ndr.db`。

### 8.1 实现要点
- **采集健康真实化**（新增 `captureHealth.ts` / `CaptureHealthPanel.tsx` / `captureHealth.test.ts` / `CaptureHealthPanel.test.tsx`）：`/capture` 顶部健康面板读取公开 `GET /health` 的 `components.capture`，以 15 秒轮询（页面隐藏时暂停），提供「刷新健康」按钮；仅当抓包能力可用、非演示模式、真实旁路任务运行且运行器存活、近 60 秒有收包流量时才判定为 `ready`，否则明确显示 `degraded/unknown` 及原因，不把模拟状态伪装为正常。面板展示模式（演示/实时）、活动任务/运行中实时任务、运行器存活、监听网卡、近期收包（60 秒）、抓包能力（平台/原因码）、原因标签与处置指引（`non_linux_platform`、`demo_mode`、`no_live_task`、`no_raw_socket_permission`、运行器/任务异常、无近期收包、能力不可用等 17 类原因码均有中文说明与操作建议）；空库与降级态下提供「创建采集任务」「前往 PCAP 回放」入口。
- **Dashboard 健康卡**：`DashboardPage.tsx` 系统健康区改用 `/health` 实时组件状态（数据库、调度器、event_bus、采集解析、实时通道），并内嵌采集健康摘要（模式、降级原因码、服务管理入口）。
- **任务 `auto_start` 与 `restart_policy`**（`TasksTab.tsx` / `CapturePage.tsx` / `captureUtils.ts` / `api/ops/capture.ts` / `types/api.ts`）：新建任务表单提供 `restart_policy` 选择（未指定时由后端默认 `none`，界面明示）与「创建后立即启动」开关；编辑运行中/等待中任务时，名称禁用并提示只允许修改 `restart_policy`，已完成/失败任务可编辑名称与策略；提交按后端 schema 发送（非 live 模式不发送 `interface`）。
- **运行时版本展示**（`lib/version.ts` / `components/RuntimeVersion.tsx` / `AppSidebar.tsx` / `LoginPage.tsx` / `AboutPage.tsx`）：统一优先读取 `GET /version` 的 `version` 与 `build`，失败时回退前端构建版本并隐藏 `build`；登录页品牌区、登录卡底部、侧栏底部、`/about` 页均展示运行时版本（`v1.0.0 build dev`），`data-version-source` 区分 `runtime` / `fallback`。
- **契约说明（非前端缺陷）**：后端 `capture/service.py` 的 `start_task` 会将显式启动的任务 `restart_policy` 置为 `on_boot`（用于服务重启恢复运行中的实时任务）。因此本环境以 `auto_start=true` 创建的 demo 任务启动后立即完成并回显「随服务恢复」，属后端既定语义；前端按后端返回展示并允许编辑为 `none`。

### 8.2 自动化验证（工作目录 `frontend`）

| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**23 个测试文件 / 223 个用例全部通过**（新增 `RuntimeVersion.test.tsx` 6 例、`captureHealth.test.ts` 18 例、`CaptureHealthPanel.test.tsx` 7 例、`TasksTab.test.tsx` 7 例；修复了 `RuntimeVersion.test.tsx` 中闭包变量类型收窄与 `captureHealth.test.ts` 旧格式健康夹具的类型断言） |
| `rm -rf dist && npm run build` | exit 0；`dist/index.html 1.19 kB (gzip 0.70 kB)`、`index-Zq9MqaBi.css 89.74 kB (gzip 16.06 kB)`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-L-y0z4Mh.js 770.32 kB`、`index-DDyxj3dm.js 1,703.62 kB (gzip 465.17 kB)`；主包 >1500 kB 告警仍在 |

### 8.3 真实后端端到端证据（1920×1080，admin 登录）
- **登录页**：`v1.0.0 build dev` 同时显示于品牌区（`data-testid="login-brand-version"`）与登录卡底部（`login-card-version`）；无横向溢出。
- **`/dashboard`**：侧栏版本为 `Sulan NDR v1.0.0 build dev`（`data-version-source=runtime`、`data-build=dev`）；系统健康区显示真实 `/health` 状态（数据库 ok、调度器 running、event_bus ok、采集解析 降级运行、实时通道 unknown）与采集健康降级摘要：`模式 demo · 原因：当前平台不支持 AF_PACKET 实时抓包、演示模式已启用、未运行实时采集任务 non_linux_platform/demo_mode/no_live_task`。
- **`/about`**：版本号 `v1.0.0（运行时）`、构建编号 `dev`、API 版本 `v1`、Python `3.14.3`、启动时间与平台数据目录正常展示。
- **`/capture` 采集健康**：`capture-health-panel` 为 `data-health-status="degraded"`，显示当前平台 `windows` 不支持 AF_PACKET 实时抓包、演示模式已启用、无实时任务三条原因码与三条处置指引；按钮「创建采集任务」「前往 PCAP 回放」可点击；无控制台运行时错误（`window.__t48errs=[]`，含 `/about → /capture → /dashboard` 的 SPA 导航与 error / unhandledrejection / console.error 钩子）。
- **任务创建/策略**：经健康面板「创建采集任务」以默认 demo 模式 + 勾选立即启动创建「T48 验收-演示采集」→ 任务 #3 启动即完成并显示「随服务恢复」；编辑改 `restart_policy=none` 成功、显示「不自动恢复」；再创建「T48 验收-运行中演示」(#4) 亦立即完成；取消勾选立即启动创建「T48 验收-待启动演示」(#5) → 行显示「待启动 · 不自动恢复 · 仅可改策略 · 0 包」，编辑时名称禁用、仅 `restart_policy` 可改，改为 `on_boot` 保存成功并显示「待启动 · 随服务恢复 · 仅可改策略」。
- **主题联动回归**：停留在 `/capture` 不刷新页面，经顶栏 `appearance-menu-trigger` 依次切换 `liujin → haoyue → qinglan → xuanqing`，四套主题均即时生效，采集健康面板保持 `degraded`，`window.__t48keep` 标记保留、无横向溢出/无告警/无错误，证明页面增量未破坏 t45 主题体系与图表联动。
- **多视口**：1366×768、1440×900、1920×1080 下 `/login`、`/dashboard`、`/about`、`/capture` 均 `documentElement.scrollWidth - innerWidth = 0`、`main` 容器 `overflowX = 0`、无 `role=alert` 错误、无 error boundary；所有视口中侧栏版本均为 `Sulan NDR v1.0.0 build dev`。
- **网络**：E2E 期间网络采集（`t48-e2e`）过滤 `statusClass=4xx/5xx` 与 `failed` 均为 0 条。

### 8.4 本轮截图（`output/capture/`）

| 文件 | 说明 |
| --- | --- |
| `t48-login-version-1920.png` | 登录页双处版本 `v1.0.0 build dev` |
| `t48-dashboard-health-1920.png` | 总览页真实系统健康与采集健康摘要 |
| `t48-capture-health-degraded-1920.png` | 采集页健康面板（degraded + 原因 + 指引） |
| `t48-capture-liujin-1920.png` / `t48-capture-haoyue-1920.png` | 采集页鎏金玄夜 / 皓月霜白主题即时切换 |
| `t48-capture-1440.png` / `t48-capture-1366.png` | 采集页 1440 / 1366 视口（健康网格无溢出） |
| `t48-dashboard-1440.png` | 总览页 1440 视口 |

### 8.5 残余风险与限制
1. **真实 Linux live-ready 路径未验**：本机为 Windows，无法产生真实 `raw_capture=true` + 运行中 live 任务 + 近期收包流量；`ready` 判定由单元测试覆盖，真实 Linux 旁路采集需在具备 `CAP_NET_RAW` 的 Linux 主机上另行验证。
2. **demo 任务启动即完成**：demo 模式任务启动后立即完成，无法用于验证运行中任务暂停/恢复/停止的生命周期；`restart_policy` 的「随服务恢复」回显来自后端 `start_task` 的既定行为，真实 live 任务需 Linux 环境验证。
3. **主包体积**：`index-DDyxj3dm.js` 为 1,703.62 kB（gzip 465.17 kB），构建仍有 >1500 kB 告警；路由级懒加载与图表按需拆包列为后续优化项（不阻塞本轮验收）。
4. **测试夹具类型**：`captureHealth.test.ts` 对旧格式 `capture: "ok"` 使用 `as unknown as HealthStatus` 以保留对历史格式的防御性断言，属测试数据构造，不涉及生产逻辑。
5. **清理**：本轮隔离目录 `output/capture/t48-tmp`、`t48-*.log`、`t48-health.json`、临时进程与端口均已清理；正式 `data/ndr.db` 与 `admin` 状态未改动。
## 9. T54 补充验收（AI 研判入口、本地语音与静默时段、主机监控文案、探针部署指南）

> 日期：2026-12-15 14:50 ~ 15:45（Asia/Shanghai）  
> 环境：Windows 11 / 后端 `uvicorn`（隔离数据目录 `output/capture/t54-tmp`，`NDR_SEED_DEMO=true`，`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`，临时管理员 `admin` 与只读用户 `t54_viewer`）+ Vite 5173  
> 范围：`frontend/src/**` 前端页面/组件/测试 + `docs/UI_QA.md`；未修改后端契约、部署脚本与正式 `data/ndr.db`。

### 9.1 实现要点
- **AI 研判入口与 URL 预填**（新增 `lib/aiLinks.ts`；修改 `AlertDetailPage.tsx`、`AlertDetailView.tsx`、`EventDetailPage.tsx`、`InsightsTab.tsx`）：告警详情与事件详情页头新增「AI 研判」按钮（`minRole=analyst`，viewer 自动禁用并提示），分别跳转 `/ai?tab=insights&kind=alert_triage&ref_type=alert&ref_id=<id>` 与 `incident_triage/incident/<id>`。`InsightsTab` 解析 URL 预填生成洞察弹窗（类型/关联对象/对象 ID）、提示来源并清空地址栏参数（`replace`），不自动提交；缺失/非法参数自动回退并给出提示；手动新增流程保持原样。
- **AI 无服务商引导与出站选项**（新增 `AiModelGuide.tsx`；修改 `AiPage.tsx`、`ProvidersTab.tsx`）：`/ai` 顶部常驻模型指引卡，未配置外部服务商时展示「尚未接入外部大模型：当前使用本地规则引擎降级运行」、DeepSeek / 通义千问 DashScope / 本地 Ollama / 内网 vLLM 四个 OpenAI 兼容示例与直达服务商按钮；配置后可显示当前默认服务商并跳转对话。`ProvidersTab` 将 `allow_local`（仅本机回环）与 `allow_private`（内网地址）做成复选项，默认关闭；保存时强制写入布尔值并保留高级 JSON 中的其余字段（如 `extra_headers`），API Key 仅写不读。
- **本地浏览器语音播报**（新增 `lib/tts.ts`、`hooks/useLocalTts.ts`、`lib/tts.test.ts`；修改 `BroadcastsTab.tsx`、`screen/hooks.ts`）：基于 `window.speechSynthesis` 与 `SpeechSynthesisUtterance` 枚举本机音色（优先 zh-CN/中文）、支持 `voiceschanged` 刷新、音色列表、语速 0.7–1.6、音量 0–1，偏好持久化到 `localStorage['tj.ui.tts']` 并跨标签同步；不支持语音合成/无音色/无中文音色均给出降级提示而不报错。`BroadcastsTab` 新增「本地语音」弹窗：复用顶栏/队列的自动播报偏好 `tj.ui.broadcastMuted`（默认静音），展示服务端 `features.tts_enabled` 约束说明，提供音色下拉、语速/音量滑块、试听「溯澜 NDR 语音播报测试」与恢复默认；`useScreenTts` 与手动播报/重播共享同一偏好。
- **可复用静默时段编辑器**（新增 `lib/quietHours.ts`、`components/ops/QuietHoursEditor.tsx` 与单测；修改 `SystemSettingsTab.tsx`、`BroadcastsTab.tsx`、`RoutesTab.tsx`）：组件包含启用开关、`input[type=time]` 起止时间、常用 IANA 时区下拉（支持未知时区回显与合法性校验）、放行优先级（不例外/仅紧急 urgent/高及以上 high）、跨午夜与当前生效摘要、保存/重置、校验错误与只读态。`/system?tab=settings` 的 `broadcast.quiet_hours` 由 JSON 文本框替换为该组件，仍保存同一 JSON 结构；`BroadcastsTab` 新增「静默时段」Drawer（admin 可编辑保存并刷新，viewer 只读展示服务端配置）；`RoutesTab` 静默时段改为时间输入、时区下拉/输入兼容、放行优先级完整，不破坏既有路由载荷。
- **主机监控降级横幅**（修改 `HostMonitorPage.tsx` 与单测）：横幅改为「部分主机监控指标不可用（降级运行）」，明确这些是主机监控指标（如虚拟机温度、风扇传感器等）不可用或平台限制，不影响流量采集与威胁检测，并给出前往 `/capture` 查看流量采集健康的链接；保留 `limitations`/`notes` 与 `data-testid=host-degraded-banner`。
- **分布式探针部署指南**（新增 `pages/distributed/deployGuide.ts`、`DeployGuideDrawer.tsx` 与单测；修改 `api/ops/distributed.ts`、`DistributedPage.tsx`）：`/distributed` 新增「部署指南」按钮与 Drawer，从 `GET /api/v1/distributed/probe-deploy-info` 读取版本、架构包名与安装栈，按「创建注册令牌 → 下载对应架构探针包并 scp → 解包并以当前中心地址安装（含自签 CA / `--insecure` 说明）→ 上线确认」分步展示；命令使用当前页面 origin，支持 x86_64/aarch64 切换与复制；接口失败时显示错误、文档指引与重试，不编造包名或命令。

### 9.2 自动化验证（工作目录 `frontend`）

| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**30 个测试文件 / 274 个用例全部通过**（新增 `aiLinks.test.ts` 12 例、`tts.test.ts` 10 例、`quietHours.test.ts`、`deployGuide.test.ts` 5 例、`DeployGuideDrawer.test.tsx` 3 例、`QuietHoursEditor.test.tsx` 4 例、`HostMonitorPage.test.tsx` 2 例） |
| `rm -rf dist && npm run build` | exit 0（built in 9.38s）；`dist/index.html 1.19 kB`、`index-BuSJZT6l.css 91.00 kB (gzip 16.21 kB)`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-L-y0z4Mh.js 770.32 kB`、`index-BVrSUb7A.js 1,761.67 kB (gzip 483.26 kB)`；主包 >1500 kB 告警仍在 |

### 9.3 真实后端端到端证据（隔离后端 + Chromium 调试浏览器）
- **告警 AI 研判**：`/alerts/1` 点击 `data-testid=alert-ai-triage` → `/ai?tab=insights`，预填弹窗 `insight-kind=alert_triage`、`ref-type=alert`、`ref-id=1`，提示「已从详情页预填：告警研判 · 告警 #1。确认信息后点击「生成洞察」才会开始生成。」，未自动提交，地址栏预填参数已清；列表保持 1 条洞察。
- **事件 AI 研判**：`/events/1` 点击 `data-testid=event-ai-triage` → 预填 `incident_triage/incident/1`，未自动提交。
- **AI 引导与服务商出站配置**：清空服务商时 `ai-model-guide[data-state=setup]` 展示四类 OpenAI 兼容示例与「前往服务商配置模型」按钮，点击进入 `/ai?tab=providers`；新增「T54 本地兼容测试」（OpenAI 兼容、Base URL `http://127.0.0.1:11434/v1`、模型 `qwen2.5:7b`、API Key `sk-t54-secret`），勾选 `provider-allow-local`、`provider-allow-private`，高级配置填 `{"extra_headers":{"X-T54":"1"},"x_custom":"keep"}` → 创建成功；数据库 `ai_providers.config` 同时保留 `extra_headers`、`x_custom`、`allow_local=true`、`allow_private=true`，响应不回显 API Key；配置后引导卡进入 `ready` 态（截图含皓月霜白 1440 视口）。
- **本地语音弹层**：`/notifications?tab=broadcasts` 打开「本地语音」弹窗，说明无需配置 TTS 服务；自动开关默认关闭并与顶栏语音按钮、`localStorage['tj.ui.broadcastMuted']` 双向同步；选择音色（如 Microsoft Huihui）、语速 1.25、音量 0.7 后 `localStorage['tj.ui.tts']` 持久化；点击试听调用 `speechSynthesis.speak`（`speechSynthesis.speaking=true`），无错误/无 `role=alert`。
- **静默时段（管理员）**：`/notifications?tab=broadcasts` 打开「静默时段」Drawer，设置启用、`23:30`–`06:30`、`Asia/Tokyo`、放行 `high` 并保存成功，DB `broadcast.quiet_hours` 与摘要「每日 23:30 至次日 06:30（跨午夜），时区 Asia/Tokyo；放行高（high）及以上优先级广播」一致；`/system?tab=settings` 「告警播报」分类同步显示同一编辑器与值，TTS 开关仍正常；`/notifications?tab=routes` 编辑路由静默时段（`23:15`/`06:45`/`Asia/Tokyo`/`urgent`）保存成功并可回填。
- **静默时段（只读用户）**：`t54_viewer` 打开 Broadcasts 静默 Drawer 显示「只读：仅管理员可修改静默时段」，所有控件 disabled、无保存按钮、读取管理员保存值；`/system?tab=settings` 的静默编辑器同样禁用并提示只读，无 `role=alert`。
- **主机监控文案**：`/system/host` 降级横幅显示「部分主机监控指标不可用（降级运行）」「以上为主机监控指标（如虚拟机温度、风扇传感器等）不可用或平台限制，不影响流量采集与威胁检测。前往采集与解析查看流量采集健康」、`/capture` 链接与 `limitations`；5 个 ECharts 图与进程/传感器数据正常渲染。
- **部署指南**：`/distributed` 打开 Drawer，读取真实 `probe-deploy-info`：`Sulan NDR Probe`、版本 `1.0.0`、构建 `dev`、当前中心 `http://127.0.0.1:5173`、四步命令与 `sulan-probe-1.0.0-linux-x86_64.tar.gz`，切 aarch64 后包名/scp/解包命令同步变化；「前往注册令牌」跳 `/distributed?tab=tokens`；在令牌页签发临时令牌成功（明文仅弹窗展示一次）。（T72 更正：该记录为 T53 当时的 tar.gz 形态；自 T64 起正式包为 `.zip`，T72 已将 `probe-deploy-info` 同步为 `.zip` 与 `python3 -m zipfile -e` 解压命令，最终实机验证见 `docs/UI_QA.md` T72 节。）
- **四主题 × 三视口回归矩阵**：对 `xuanqing/haoyue/liujin/qinglan` × `1366×768 / 1440×900 / 1920×1080` × 5 个关键页面（`/dashboard`、`/ai?tab=insights`、`/notifications?tab=broadcasts`、`/system/host`、`/distributed`）共 60 次页面加载检查：主题持久化与 `data-theme` 一致、`documentElement.scrollWidth` 与 `main` 无横向溢出、目标内容加载完成、`role=alert` 为 0。
- **四主题 × 三视口弹层回归矩阵**：4 类弹层（洞察预填 Modal、本地语音 Modal、静默时段 Drawer、部署指南 Drawer）× 12 主题/视口组合共 48 次打开检查：弹层矩形均在视口内、内部无横向溢出、页面无横向溢出、无 `role=alert`。
- **SPA 运行时错误钩子**：在 `xuanqing` 1920 视口挂载 `window error / unhandledrejection / console.error` 钩子后，经侧栏 SPA 导航 `/system/host → /ai → /notifications → /distributed`，`window.__t54errs` 为空、无 `role=alert`、主内容正常渲染。

### 9.4 本轮截图（`output/capture/`）

| 文件 | 说明 |
| --- | --- |
| `t54-alert-ai-prefill-1920.png` / `t54-event-ai-prefill-1920.png` | 告警/事件详情跳转 AI 研判后的 URL 预填弹窗（未自动提交） |
| `t54-ai-guide-setup-1920.png` | 未配置外部服务商时的 AI 模型引导卡（setup） |
| `t54-ai-guide-haoyue-1440.png` | 皓月霜白 1440 视口下 AI 引导卡（配置后 ready 态） |
| `t54-ai-provider-created-1920.png` | 新增本地兼容服务商与出站选项保存成功 |
| `t54-broadcast-local-voice-1920.png` / `t54-broadcast-voice-qinglan-1366.png` | 本地语音设置弹窗（1920 默认主题 / 1366 青岚主题） |
| `t54-broadcast-quiet-drawer-1920.png` | Broadcasts 静默时段 Drawer（管理员可编辑） |
| `t54-system-quiet-hours-1920.png` | `/system` 告警播报分类中的可视化静默编辑器 |
| `t54-routes-quiet-time-1920.png` / `t54-routes-quiet-saved-1920.png` | 路由静默时段时间/时区/优先级输入与保存回填 |
| `t54-host-degraded-banner-1920.png` / `t54-host-banner-1366.png` | 主机监控降级横幅新文案与 `/capture` 链接（1920 / 1366） |
| `t54-distributed-deploy-guide-1920.png` / `t54-deploy-guide-liujin-1440.png` | 探针部署指南 Drawer（x86_64、aarch64 切换；鎏金玄夜 1440） |
| `t54-viewer-quiet-readonly-1920.png` / `t54-viewer-system-quiet-readonly-1920.png` | viewer 只读查看 Broadcasts 静默 Drawer 与系统设置编辑器 |

### 9.5 残余风险与限制
1. **部署指南错误态仅单测覆盖**：浏览器内用 `window.fetch` 覆盖制造 `probe-deploy-info` 失败未生效（Drawer 使用已缓存查询，仍显示真实数据）；错误提示、文档指引与重试由 `DeployGuideDrawer.test.tsx` 覆盖，未在浏览器中强制造接口失败。
2. **真实音频输出未验证**：无头 Chromium 中试听使 `speechSynthesis.speaking=true` 且无异常，但无法确认扬声器实际发声；音色与偏好选择/持久化已验。
3. **真实外部大模型推理未验证**：临时服务商指向不存在的 `127.0.0.1:11434`，仅验证了出站选项与高级 JSON 持久化、API Key 不回显及引导卡状态切换；未验证真实 LLM 连通性（临时库随本轮清理删除）。
4. **主包体积**：`index-BVrSUb7A.js` 1,761.67 kB（gzip 483.26 kB），构建仍有 >1500 kB 告警；路由级懒加载与图表按需拆包仍是后续优化项。
5. **HostMonitorPage 尾段重建**：本轮编辑中该文件尾段被工具截断，已依据原逻辑重建并由 `HostMonitorPage.test.tsx` 与浏览器实测复核（5 个图表、进程与传感器区域渲染正常）；后续改动建议整体替换而非局部大范围编辑。
6. **清理**：本轮隔离目录 `output/capture/t54-tmp`、临时 `t54-*.log` 与临时进程均已清理；正式 `data/ndr.db` 与 `admin` 状态未改动。

## 10. T62 补充验收（控制台总览实时窗口与常驻实时状态区）

> 日期：2026-12-15 17:25 ~ 17:48（Asia/Shanghai）  
> 环境：Windows 11 / 后端 `uvicorn`（隔离数据目录 `output/capture/t62-tmp/data`，`NDR_SEED_DEMO=true`，`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`；隔离库管理员临时补丁 `must_change_password=0`）+ Vite 5173  
> 范围：`frontend/src/pages/dashboard/**`、共享实时组件/工具（`pages/screen/realtime.ts`、`components/RealtimeStatusBar.tsx`、`RealtimeStatusPanel.tsx`）、对应单测与 `docs/UI_QA.md`；未修改后端契约、部署脚本与正式 `data/ndr.db`。

### 10.1 实现要点
- **时间窗扩展**：`/dashboard` 复用 `SCREEN_WINDOWS`，新增「实时」（`window=realtime`，后端解释为最近 60 秒）；窗口状态与 URL `?window=` 同步。实时窗口约每 3 秒轮询 `GET /api/v1/dashboards/overview?window=realtime`（尊重响应 `meta.refresh_after_ms`，限制在 2–10 秒区间），非实时窗口保持 30 秒轮询；页面隐藏暂停、失败指数退避（上限 30 秒）、切换窗口/卸载通过 `AbortSignal` 取消旧请求。WebSocket `stats.tick` / `alert.created` / `incident.*` 仍触发查询失效（约 900ms 合并）。
- **常驻实时状态区**（`DashboardRealtimeStatus.tsx` 复用 `RealtimeStatusPanel`）：每 3 秒轮询 `GET /api/v1/dashboards/realtime-status`，展示实时/降级状态与 `degraded_reasons` 中文说明、采集状态（任务/网卡/收包/degraded 原因）、WebSocket 可用与连接数、探针在线/总数、最近 60 秒流量速率（bps、流/分、包、pps）、新增/严重/高危告警、活跃事件、最新告警时间；0 与缺失（`—`）区分；不绘制无数据 Sparkline。
- **新鲜度与降级**：页面头部与状态区均显示「最后更新 HH:MM:SS · 距今 x 秒」，每秒本地跳秒；超过 10 秒未更新或请求失败时保留上次成功快照，切换为「数据陈旧 / 连接中断」样式，不显示「实时」；加载阶段显示骨架不闪假数字；减少动效下不脉冲。状态摘要通过 `role=status aria-live=polite` 播报，详情明细不进入实时播报区。

### 10.2 自动化验证（工作目录 `frontend`）

| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**38 个测试文件 / 359 个用例全部通过**（新增 `pages/dashboard/realtimeDashboard.test.ts` 9 例、`pages/dashboard/DashboardRealtimeStatus.test.tsx` 14 例；包含 3s/30s 轮询切换、隐藏暂停、失败退避、WS 失效合并、live/degraded/stale/error/loading 各态、0/缺失、aria 与减少动效） |
| `rm -rf dist && npm run build` | exit 0（2665 modules）；`index-CmvJnhsw.css 94.03 kB`、`query-*.js 93.96 kB`、`react-*.js 208.65 kB`、`echarts-L-y0z4Mh.js 770.32 kB`、`index-I2BA_QSH.js 1,820.11 kB`；主包 >1500 kB 告警仍在 |

### 10.3 真实后端端到端证据（隔离后端 + Chromium 调试浏览器）
- **默认实时窗口（T78 后；T62 当时默认为 24h）与加载骨架**：`/dashboard` 无 `?window` 时默认请求 `window=realtime` 并显示实时状态骨架，约 3–4 秒后转为「降级」；`documentElement.scrollWidth == innerWidth == 1920`，无未捕获错误。T78 的默认窗口验收见 §14。
- **切实时窗口与请求 URL**：真实点击 `[data-testid=dashboard-window-realtime]` 后 URL 变为 `/dashboard?window=realtime`，按钮 `aria-pressed=true`；网络事件确认最新请求为 `GET /api/v1/dashboards/overview?window=realtime` 200。新鲜度时间逐秒跳动（17:38:48 → 51 → 52）。
- **轮询节奏**：`overview?window=realtime` 响应间隔约 3028/1994/3027/2302/3050/2002 ms；`realtime-status` 约 3030/2314/3049/1991/10154/3025/637/3037/1994 ms（3 秒轮询叠加 WS 触发失效；其中一次约 10 秒为页面/采样暂停窗口）。
- **WS 事件驱动刷新**：页面内通过 API 注入 `POST /api/v1/alerts`（`T62 实时状态注入告警`，`severity=critical`）→ 201；500ms 内实时状态区新增告警 0→1（严重 1）、KPI 告警总数 1/待处置 1/严重 1，页面头部与状态区新鲜度同步更新。
- **流量速率**：注入会话流 `POST /api/v1/capture/flows`（TCP/HTTPS，双向共 6144 字节、60 包）→ 201；4.2 秒后状态区显示 819 bps、1 流/分、1 流、60 包、1 pps；KPI 采集流量 6 KB。
- **后端中断与陈旧态**：终止隔离后端后 3 秒内状态区变为「连接中断」，描述为「实时状态接口请求失败，保留上次快照；最后更新 17:42:37 · 距今 5 秒」，头部显示「更新失败 · 数据陈旧」，KPI 旧值（告警 1、819 bps、新增告警 1）保留；持续采样至 42 秒保持稳定、无未捕获错误；顶栏显示「重连中」，内容区显示「总览刷新失败，已保留上次成功快照」错误条与重试按钮。
- **后端恢复**：用相同隔离环境重启后端后未刷新页面，约 18 秒自动恢复为「降级」态，新鲜度回到「距今 0 秒」，旧错误条消失，无未捕获错误。
- **四主题 × 三视口矩阵**：`xuanqing / haoyue / liujin / qinglan` × `1366×768 / 1440×900 / 1920×1080` 共 12 格加载 `/dashboard?window=realtime`：全部 `docW=innerW`、`docH=innerH`、无横向溢出、无页面级崩溃、实时窗口 `aria-pressed=true`、状态摘要 `role=status aria-live=polite` 正常；深色/浅色背景色与四主题 token 一致（玄青曜黑 `rgb(7,12,21)`、皓月霜白 `rgb(238,242,247)`、鎏金玄夜 `rgb(10,8,5)`、青岚碧影 `rgb(4,17,15)`）；两格瞬时处于加载骨架后自动恢复。

### 10.4 本轮截图（`output/capture/`，共 17 张）

| 文件 | 说明 |
| --- | --- |
| `t62-dashboard-1920-default.png` | 24h 默认窗口 + 实时状态区（降级） |
| `t62-dashboard-realtime-1920.png` | 实时窗口（注入告警前、0 值空态） |
| `t62-dashboard-realtime-injected-1920.png` | WS 推送后新增严重告警 1、KPI 告警 1 |
| `t62-dashboard-realtime-traffic-1920.png` | 注入会话流后 819 bps / 1 流/分 / 60 包 |
| `t62-dashboard-realtime-backend-down-1920.png` | 停后端后的「连接中断」、数据陈旧与旧快照保留 |
| `t62-dashboard-{1366,1440,1920}-{xuanqing,haoyue,liujin,qinglan}.png` | 四主题 × 三视口回归矩阵（12 张） |

### 10.5 残余风险与限制
1. **Windows 演示环境固定为降级态**：Windows 平台无 AF_PACKET 实时抓包，且演示模式开启，`/dashboards/realtime-status` 返回 `degraded`（`non_linux_platform / demo_mode / no_live_task`），因此浏览器 E2E 只验证到 `degraded` 及失败/恢复态；`live` 分支由单测覆盖，未在真实 Linux 抓包环境实机验证。
2. **WS 推送与轮询叠加**：`stats.tick`（约 5 秒）与查询失效机制会让实时窗口出现约 2–3 秒间隔的额外请求；非实时窗口也可能被 WS 事件提前刷新，但轮询兜底仍为 30 秒。
3. **隐藏暂停/减少动效/退避仅单测覆盖**：浏览器内未逐项切换 `prefers-reduced-motion` 或页面隐藏状态验证；这些分支由新增及既有单测覆盖。
4. **重启后的数据变化**：恢复测试中后端重启会重新执行演示种子，KPI 数值由 1 回到 0；属隔离后端生命周期行为，不是前端数据残留。
5. **清理**：本轮隔离目录 `output/capture/t62-tmp`、临时后台进程与端口均已清理；保留 `output/capture/t62-*.png` 17 张；正式 `data/ndr.db` 与 `admin` 状态未改动。

---

## 11. T63 前端健壮性与共享 EChart 修复（2026-12-15）

### 11.1 改动要点
- **共享 `EChart` 根治 `removeChild` 崩溃**：`frontend/src/charts/EChart.tsx` 为 ECharts 保留专用宿主 div，loading 骨架与空态改由独立绝对定位覆盖层渲染（不再与 React 子节点共用同一容器）；`chart.dispose()` 只在组件卸载或显式 `theme` prop 变化时调用，loading/empty/chart 状态切换不再销毁/清空 React 管理的 DOM。`ScreenChart` 的 key 包装保留为额外保险。
- **`PageErrorBoundary` 重试与路由复位**：新增 `resetKey` 变化自动清错并重挂载 (`renderKey`)，重试按钮真正重挂载子树；`showDetails` 错误详情默认仅开发环境显示并支持折叠，生产环境不泄露异常细节；`AppLayout` 以路由位置作为 `resetKey`。
- **数组/字符串字段系统加固**：新增 `frontend/src/lib/arrays.ts`（`asArray` / `asRecord` / `asText` / `asStringArray` / `asNumber`），并应用到 `DataTable`（过滤 null 行与安全 columns/pageSizes）、`Chips`（IocChip 空白/缺失值）、`Timeline`、`CodeBlock`（非字符串 code）、`RealtimeStatusBar`（reasons 缺失）、`DashboardPage`、`IdsRulesTab`（pattern / pattern_type）、`SandboxTab`（embedded.hashes 等 IOC 与 timeline）、`LookupTab`、`IocTab`、`TlsTab`、`TasksTab`、`FirewallsTab`、`VendorsTab`（supported_actions / capabilities 归一化、空能力回落完整默认动作集）、`vendorUtils` 等。

### 11.2 自动化验证（工作目录 `frontend`）
| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**46 个测试文件 / 384 个用例全部通过**（较 T62 基线 38/359 新增 8 个测试文件、25 个用例：`lib/arrays` 5、`PageErrorBoundary` 5、`EChart` 4、`domainRobustness` 4、`IdsRulesTab` 2、`SandboxTab` 1、`ResponseTabs.robustness` 2、`RealtimeStatusBar.reasons` 1，另有 `TasksTab` 删除流程 1、`vendorUtils` 1） |
| `rm -rf dist && npm run build` | exit 0（2666 modules）；`index-D5ui_FJ4.css 94.05 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-DwOhmUmk.js 1,823.26 kB`；仅 chunk 体积提示 |

### 11.3 隔离真实后端浏览器验证（Windows 演示种子，1440×900）
- **共享 EChart 空态 ↔ 图表全链路回归**：直接访问 `/dashboard?window=realtime`（控制台总览图表使用共享 `EChart`，不经过 `ScreenChart`）。注入严重告警 A（`POST /api/v1/alerts` → 201 id=22）后图表出现（2 个 canvas），无错误边界与未捕获错误；等待 60 秒窗口过期，页面切到空态（`当前时间窗内暂无告警或事件` / `暂无数据`），无错误边界；再次注入严重告警 B（201 id=23）后图表重新渲染并显示告警 B，`hasEmpty=false`、无错误边界、`window.__t63errs=[]`、`docW=innerW=1440`。修复前相同 非空→空→非空 链路曾确定性触发 `Failed to execute 'removeChild' on 'Node'`，现已被共享修复覆盖。截图：`output/capture/t63-echart-empty-to-chart-1440.png`。
- **关键管理页不再崩溃/无横向溢出**：`/response`（厂商支持矩阵渲染 11 张卡片）、`/detection?tab=ids`（IDS 规则列表 20 行、无 `undefined` 文案）、`/intel?tab=sandbox`（沙箱空态正常）、`/capture` 均无 `page-error-boundary`、`docW=innerW=1440`。截图：`output/capture/t63-detection-ids-1440.png`。
- **清理**：隔离目录 `output/capture/t63-tmp`、本轮后台后端/vite 进程与 5173/8000 监听均已清理；保留 2 张 `t63-*.png`；未改动正式 `data/ndr.db` 与 `admin`。

### 11.4 残余风险与未验证边界
1. **恶意字段的浏览器端注入未逐项实机复现**：服务端接口通常返回规范结构，`embedded.hashes`/`supported_actions`/`pattern` 等脏数据/缺字段组合由 Vitest 组件测试覆盖；浏览器 E2E 只验证了真实接口下的空态↔图表与页面加载。
2. **真实生产错误详情展示**：`PageErrorBoundary` 生产环境隐藏详情/开发环境折叠显示由单元测试覆盖，未在 production build 中人为触发错误验证。
3. **原线上 `Cannot read properties of undefined (reading 'length')` 触发链**：服务端日志无 5xx，静态加固已覆盖已知 `.length` 风险点（IocChip/Timeline/DataTable/IdsRulesTab/SandboxTab/TlsTab/RealtimeStatusBar/DashboardPage/FirewallsTab/VendorsTab 等），但未取得当时浏览器会话现场，无法断言唯一根因。

---

## 12. T55 真机最终构建 UI 验收（2026-12-15）

> 环境：真实 openEuler 24.03 LTS 主机 `192.0.2.138:9443`（最终构建 `1.0.0.20261215112738.nogit`），无头 Chromium 通过 Playwright 登录临时管理员 `t55_verify`；临时账号与测试数据验收后全部清理，`admin` 未动，审计保留。

### 12.1 新功能与交互验收
| 场景 | 结果 |
| --- | --- |
| AI 服务商出站门控 | 未勾选 `allow_private` 时以本机 AI 服务商地址创建被 **422** 拒绝并提示 SSRF 限制；勾选 `allow_private` 后创建本机 OpenAI 兼容 mock 服务商 201、测试连接 200（17.3ms）、设为默认成功 |
| 告警/事件 AI 研判入口 | `/alerts/6` 详情「AI 研判」跳转 `/ai?tab=insights` 并预填 `alert_triage/alert/6`，需手动确认后生成；`/events/1` 同样预填 `incident_triage/incident/1`，无自动提交 |
| 真实研判与降级 | 通过 mock 服务商生成真实洞察（`is_fallback=false`, verdict `suspicious`, confidence `0.82`）；删除服务商/洞察后展示模型配置引导并生成本地规则降级洞察（`is_fallback=true`, provider `fallback`） |
| 静默时段 | 编辑器保存 `enabled=true, 18:06–20:06, Asia/Shanghai, allow_priority=high`，刷新后保持；`normal` 广播状态 `suppressed/quiet_hours`，`high` 广播状态 `pending`；测试后精确恢复原设置 |
| 路由静默 | 静默开始/结束渲染为 `input[type=time]`，时区与优先级选项可用 |
| 本地语音 | 面板枚举 3 个浏览器音色；选择音色、语速 1.3、音量 0.5 刷新后保持（`localStorage`）；试听不发服务端 TTS 请求；禁用 `speechSynthesis` 时显示「当前浏览器不支持语音合成（speechSynthesis），自动朗读与试听已禁用；播报仍可手动标记已读。」 |
| 主机监控降级 | `/system/host` 显示「部分主机监控指标不可用（降级运行）」及温度/风扇传感器提示，不伪装正常 |
| 探针部署指南 | `/distributed` 打开「部署指南」Drawer，读取真实 `/api/v1/distributed/probe-deploy-info`，展示版本、当前中心、x86_64/aarch64 切换、解包/安装命令、`--ca-cert`/`--insecure`、要求与复制按钮 |

### 12.2 最终构建回归与截图
- 最终构建 Playwright 回归 6 个页面：`/dashboard`、`/distributed`、`/system/host`、`/capture`、`/logs`、`/ai?tab=providers`，全部 `has_build=true`、`console_errors=[]`、`page_errors=[]`、无「实时连接已断开，正在重连…」横幅；总览页实时连接状态为实时。
- 截图 20 张（`output/capture/`）：
  - 交互流程 14 张（清单共 14 个文件名）：`t55-alert-ai-triage-1920.png`、`t55-event-ai-prefill-1920.png`、`t55-ai-prefill-1920.png`、`t55-ai-triage-result-1920.png`、`t55-ai-guide-setup-1920.png`、`t55-ai-guide-fallback-1920.png`、`t55-ai-providers-1920.png`、`t55-quiet-hours-editor-1920.png`、`t55-quiet-hours-persisted-1920.png`、`t55-routes-quiet-1920.png`、`t55-local-voice-panel-1920.png`、`t55-local-voice-unsupported-1920.png`、`t55-host-monitor-1920.png`（以及 `t55-probe-deploy-guide-1920.png`）。
  - 最终构建 6 页：`t55-final-dashboard-1920.png`、`t55-final-host-1920.png`、`t55-final-capture-1920.png`、`t55-final-logs-1920.png`、`t55-final-ai-1920.png`、`t55-final-deploy-1920.png`。

### 12.3 未验证边界
- 本机 mock 服务商验证了真实 AI 调用链与降级/清理路径，但真实第三方远程 AI 服务仍未联调。
- 静默时段/广播抑制通过 API 状态与 UI 持久化验证，未接入真实企业微信/飞书/钉钉/SMTP 通道；浏览器本地语音仅验证面板、持久化与禁用提示，未验证真实声卡音频输出与所有浏览器音色兼容性。
- 全站各业务页面逐项 CRUD/表单自动化浏览器交互、真实防火墙 live 外呼、真实 aarch64/Docker 与多探针并发/断网续传仍未实机验证。
- 截图/临时结果文件（`t55_*`）已清理；仅保留 `t55-*.png` 与文档证据。

---

## 13. T65 流量趋势文字重叠修复、全站文字重叠排查与 T63 错误边界复核（2026-12-15）

### 13.1 根因与改动
1. **流量趋势双轴文字重叠（用户反馈）**：`OverviewPage` 的 `trafficOption` 中右轴 `yAxis[1].name = '会话'` 默认绘制在右上角（`nameLocation: 'end'`），与右上角 `legend` 的「会话数」文字重叠（`grid.top` 仅 30）。修复：抽出 `frontend/src/pages/screen/overviewTrafficOption.ts`（`buildTrafficTrendOption`），移除双轴 `name`/`nameTextStyle`（单位由「流量 Mbps」「会话数」图例承载），`legend` 固定在 `top: 0 / right: 8`，`grid.top: 34 / right: 16 / bottom: 0 / containLabel: true`，legend 与 series 名称严格一致；`OverviewPage` 用 `useMemo` 调用。新增 `overviewTrafficOption.test.ts` 6 个用例（无轴名校验、legend 与 grid 间距、图例系列一一对应、tooltip 含单位、空时间线/零窗口无 NaN、realtime 与 30d 标签格式）。
2. **共享 EChart 空态底层占位图与 Overlay 视觉重叠（全站排查中发现）**：T63 之后 `EChart` 使用常驻宿主，loading/empty 时仍会 `setOption` 渲染 canvas。ECharts 5.6 对空数据饼图默认绘制灰白占位圆环与中心「0 告警」（`emptyCircleStyle`），而空态覆盖层背景透明，因此在 `/screen/overview?window=realtime` 无告警时，底层占位环/文字与 `EmptyState` 图标及「时间窗内暂无告警」重叠（修复前截图对比与 DOM 验证确认）。修复：`frontend/src/charts/EChart.tsx` 宿主 className 改为 `cn('absolute inset-0', (loading || empty) && 'invisible')`，保持挂载与 sizing 不变，进入图表态恢复可见。`EChart.test.tsx` 增加 empty/loading 宿主不可见、图表态恢复可见的断言。该修复同时覆盖 dashboard、asset detail、AI usage、system host、host monitor 等所有共享 EChart 消费者的空态/加载态。
3. **T63 错误边界修复复核**：`PageErrorBoundary` 的 `resetKey`/`renderKey` 重挂载与错误详情折叠、`EChart` 的独立覆盖层/常驻宿主修复均在当前源码与构建中；本轮未再出现 `removeChild` 或 `reading 'length'` 错误边界。
4. **T65 后续补充修复（主机监控 1440 布局/趋势图右缘）**：`frontend/src/pages/system/HostTab.tsx` 与 `HostMonitorPage.tsx` 的 KPI 行由 6 列固定改为 `grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6`（1440 下为 3 列、1366/1920 同理按断点自适应，消除「系统负载」值文本被裁切）；`frontend/src/pages/system/hostMonitorCharts.ts` 将 `BASE_GRID`/网格配置 `right` 调整为 `34`（`left:6, top:28~30, bottom:2, containLabel:true`），为最右端 x 轴时间标签预留半宽；`hostMonitorUtils.test.ts` 对 CPU/内存、网络、磁盘 IO 三个趋势图新增 `expect(opt.grid.right).toBeGreaterThanOrEqual(32)` 断言。修改后前端门禁 `tsc` exit 0、Vitest 47 文件 / 390 用例通过、生产构建通过（dist 产物见 13.3）。

### 13.2 全站文字重叠排查覆盖与例外
- **检测方法**：Playwright 注入扫描脚本，遍历可见文本节点（`NodeFilter.SHOW_TEXT`），用 `Range.getClientRects()` 取每行文本矩形，按所有 overflow 祖先与视口裁剪，排除同元素/父子包含、隐藏/aria-hidden、`content-visibility: hidden`、闭合 `<details>` 非 summary 内容与闭合对话框；两矩形交集 > 2px 且重叠面积比 ≥ 8% 或面积 > 12px² 记为候选，逐项人工复核截图。
- **路由矩阵**：26 个路由 × 4 主题（玄青曜黑/皓月霜白/鎏金玄夜/青岚碧影）× 3 视口（1366×768、1440×900、1920×1080）= **312 次**，结果 `overlaps=0`、`boundary=0`、`docW=innerW`（无横向溢出）。覆盖 `/dashboard`、`/capture`、`/detection`、`/intel`、`/events`、`/alerts`、`/search`、`/assets`、`/ai`、`/reports`、`/response`、`/notifications`、`/logs`、`/distributed`、`/network`、`/system`、`/system/host`、`/system/users`、`/system/audit`、`/about`、`/account/security`、`/account/appearance`、`/screen/overview?window=24h`、`/screen/topology?window=24h`、`/screen/geo?window=24h`、`/screen/attack-chain?window=30d`。
- **详情页补充**：`/alerts/25` 与 `/events/1` 在 1366×768 / 1440×900 / 1920×1080 三视口扫描均 `overlaps=0`、`boundary=false`、`docW=innerW`；`/assets/5` 在 1440×900 截图与扫描 `overlaps=0`。
- **弹窗/抽屉矩阵**：19 类场景 × 6 组合（1440 四主题 + 1366/1920 玄青曜黑）= **114 次**，全部成功找到弹层、`overlaps=0`、无 pageerror。场景：采集任务创建、TLS 密钥库、TLS key-log 导入、IDS 规则创建、响应设备创建、响应策略创建、本地语音、静默时段抽屉、通知路由创建、AI 洞察创建、AI 服务商创建、探针部署指南抽屉、用户创建、令牌签发、日志源创建、网络路由创建、GeoIP 升级源新增、大屏实时状态浮层、告警详情抽屉。说明：`alerts-drawer` 在 1366×768 点击表格行会进入 `/alerts/{id}` 整页详情（响应式行为），已用深链 `?drawer=alert:25` 单独验证该抽屉 `overlaps=0`。
- **ECharts canvas 内文字**：逐项核对 `overviewTrafficOption`、Dashboard `TrendChart`/`SeverityDonut`、AI 用量页双柱图、系统主机历史图、主机实时监控图、拓扑/地理/攻击链配置与截图（1440 玄青曜黑 + overview 四主题/三视口/多时间窗）。流量趋势卡片 KPI（总流量/会话总数）、副标题、图例、双轴刻度、单位、时间窗徽标在 1366/1440/1920、四主题与 realtime/1h/6h/24h/7d/30d 下均无重叠、无越界裁切；其余图表图例均位于 grid 上方且无轴 `name` 冲突。
- **设计例外与登记（非重叠）**：(a) 表格单元格、告警标题、事件标题等使用 `truncate/ellipsis` 的单行省略属有意设计（悬停/详情可看全文），不计为重叠；(b) ~~1440 宽度下系统设置「主机监控」KPI「系统负载」裁切~~ → **已修复**（T65 后续补充修复 #4：KPI 行改为 `grid-cols-2 md:grid-cols-3 2xl:grid-cols-6`，1440 下 3 列不再裁切）；(c) ~~主机实时监控趋势图最右端 x 轴时间标签尾部裁切~~ → **已修复**（T65 后续补充修复 #4：`hostMonitorCharts.ts` `right: 34` + 测试断言 `grid.right >= 32`）；(d) ECharts canvas 内文本无法用 DOM 扫描器覆盖，本轮以配置审查 + 放大截图人工复核为准，详见 13.6 未验证边界。

### 13.3 自动化门禁（工作目录 `frontend`）
| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**47 个测试文件 / 390 个用例全部通过**（T63 基线 46/384；新增 `overviewTrafficOption.test.ts` 6 个用例，`EChart.test.tsx` 原有用例补充 invisible 断言；无 skip/xfail） |
| `rm -rf dist && npm run build` | exit 0（2667 modules）；`index-CuZ1C53V.css 94.08 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-bQJB1hld.js 1,823.27 kB`（T65 最终构建，含主机监控后续修复）；仅 chunk 体积提示 |

### 13.4 隔离真实后端浏览器 E2E 与 T63 复核
- **环境**：临时目录 `output/capture/t65-tmp/data` 下独立 SQLite（`NDR_DATA_DIR` / `NDR_DATABASE_URL`、`NDR_SEED_DEMO=true`、`NDR_ENV=development`、`NDR_DEMO_MODE=true`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`、`PYTHONDONTWRITEBYTECODE=1`），仅对隔离库管理员置 `must_change_password=0`；隔离后端 `127.0.0.1:8000`（uvicorn）与前端 `127.0.0.1:5173`（vite）。正式 `data/ndr.db` 与 `admin` 未触碰。
- **全路由浏览器遍历**：1440×900 玄青曜黑依次访问 26 个路由，逐路由监听 `pageerror` 与 `console.error`：全部 `boundary=false`、`docW=innerW=1440`、`errs=[]`，无错误边界、无未捕获异常、无控制台错误；`/alerts/25`、`/events/1` 同法扫描无边界/无溢出。
- **大屏核心交互**：`/screen/overview?window=realtime` 切换 1h/6h/24h/7d/30d/realtime 全部无错误边界、无溢出；实时状态浮层打开正常（`降级`，420×492 位于视口内）；四主题（玄青曜黑/皓月霜白/鎏金玄夜/青岚碧影）在 24h 下均正确切换 `data-theme`、三张图表 canvas 正常、无错误。
- **共享 EChart / 错误边界空↔图回归**：`/screen/overview?window=realtime` 初始无告警（`echart-empty=1`、`时间窗内暂无告警`、告警等级分布宿主 `invisible=true`）；`POST /api/v1/alerts`（201，id=22）后 5 秒内图表出现（empty=0、宿主可见、`cw=257`、1 个 canvas）；在隔离库将测试告警 `first_seen/created_at/last_seen` 拨回 5 分钟前模拟 60 秒窗口过期，5 秒后页面回到空态（empty=1、宿主 `invisible=true`、告警总数 0）；再注入告警（201，id=25）后图表恢复（empty=0、宿主可见），全程无 `page-error-boundary`、无 `removeChild`、无 pageerror/console.error、无横向溢出（`docW=innerW=1440`）。与 T63 在 `/dashboard` 的回归结论一致，本轮修复在共享 `EChart` 层保持有效。
- **构建验证说明**：浏览器 E2E 运行于 Vite 开发服务（与生产构建同一套源码）；`tsc`、全量 Vitest 与 `index-bQJB1hld.js` 生产构建均已通过（旧 `index-BHvj03vA.js` 已从 `dist/assets` 删除）。生产 `dist/` 由 T64 发布包直接携带并在实机 9443 上验证，详见 `docs/DEPLOYMENT_VERIFICATION.md` 的 T64 记录。

### 13.5 本轮截图（`output/capture/`，共 29 张，均为 `t65-*.png`）
- **流量趋势修复与四主题/视口**：`t65-overview-24h-1440-{xuanqing,haoyue,liujin,qinglan}.png`、`t65-overview-24h-1366.png`、`t65-overview-24h-1920.png`、`t65-overview-30d-1440.png`。
- **空态/图表/实时状态**：`t65-overview-realtime-empty-1440-xuanqing.png`（空态底层占位环已隐藏）、`t65-overview-realtime-chart-1440-xuanqing.png`、`t65-overview-realtime-detail-1440-xuanqing.png`。
- **全站与图表**：`t65-dashboard-1440.png`、`t65-dashboard-trend-1440.png`、`t65-asset-5-1440.png`、`t65-ai-usage-charts-1440.png`、`t65-system-host-charts-1440.png`、`t65-hostmonitor-charts-1440.png`、`t65-topology-1440.png`、`t65-geo-1440.png`、`t65-attack-chain-1440.png`、`t65-alert-detail-1440.png`、`t65-event-detail-1440.png`。
- **弹窗/抽屉代表截图（1440 玄青曜黑）**：`t65-dialog-capture-tls-import-1440-xuanqing.png`、`t65-dialog-detection-ids-create-1440-xuanqing.png`、`t65-dialog-response-fw-create-1440-xuanqing.png`、`t65-dialog-notif-quiet-1440-xuanqing.png`、`t65-dialog-distributed-guide-1440-xuanqing.png`、`t65-dialog-alerts-drawer-1440-xuanqing.png`、`t65-dialog-users-token-1440-xuanqing.png`、`t65-dialog-ai-provider-create-1440-xuanqing.png`。

### 13.6 未验证边界与清理
- **未验证边界**：(1) ECharts canvas 内部文字以配置审查与截图人工复核，未对 canvas 像素做 OCR 级自动重叠检测；tooltip/下拉展开后的瞬态浮层未纳入全量自动扫描；(2) 弹窗矩阵覆盖 19 类主要弹层，未覆盖全部二级确认框、行内编辑态与空态/错误态的任意组合；(3) 生产 `dist` 通过 nginx 反代的真实部署未在本轮验证（后续 t64 打包/部署任务）；(4) 1366×768 下 `alerts` 点击行进入整页详情属响应式行为，已额外扫描详情页，非缺陷；(5) 深色/浅色主题动效与 hover 态未逐帧对比。
- **清理**：临时目录 `output/capture/t65-tmp`、隔离后端/前端后台作业与 5173/8000 监听均已清理；仅保留 `output/capture/t65-*.png` 29 张；正式 `data/ndr.db` 与 `admin` 未改动。

## 14. T78 大屏与控制台总览默认实时窗口（2026-12-15）

### 14.1 改动摘要
- **默认窗口改为实时**：`resolveScreenWindow` 与 `useScreenWindow` 缺省回退由 `24h` 改为 `realtime`；`useScreenWindow('realtime')` 在默认窗口时从 URL 移除 `window`，显式历史窗口（`1h/6h/24h/7d/30d`）仍写入 `?window=...`，刷新保持。非法/未知窗口值（如 `?window=15m`）回退为实时窗口，URL 保留原值（当前实现）。
- **API 客户端默认值**：`src/frontend/src/api/ops/dashboards.ts` 的 `overview/traffic/threats/geo` 默认 `window='realtime'`，`topology/attackChains` 使用 `params.window ?? 'realtime'`；显式传入的窗口不变。
- **五个页面接入**：`OverviewPage`、`TopologyPage`、`GeoPage`、`AttackChainPage` 与 `DashboardPage` 均使用 `useScreenWindow('realtime')`；`AttackChainPage` 由原来的 30d 改为默认实时。
- **非实时窗口不再被 3s 轮询**：大屏页的实时轮询 helper 在非 `realtime` 窗口返回 `false`；`/dashboard` 历史窗口恢复 30s 轮询；`realtime-status` 常驻区仍按约 3s 独立轮询。
- **WS 推送失效按窗口门控**：`useScreenLive` 新增可选 `window`，仅在 `realtime` 时对 WS 事件执行 600ms 合并失效（非实时仍调用 `onEvent`，合并期内切到非实时会取消待执行失效）；`DashboardPage` 对 `['screen','dashboard']` 的 900ms 合并失效仅在实时窗口执行，`REALTIME_STATUS_QUERY_KEY` 仍始终失效。原有大屏 15s 软刷新逻辑保持不变。
- **文档同步**：`src/docs/UI_QA.md` §10.1 与 §10.4 更新为 T78 起默认实时（并保留 T62 当时默认 24h 的历史说明）；`src/docs/DESIGN_SYSTEM.md` §7.1 路由示例与「大屏约束」同步为 `window=realtime` 默认、历史窗口仍可显式使用。

### 14.2 自动化门禁（工作目录 `src/frontend`）
| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**49 个测试文件 / 397 个用例全部通过**（约 18.78s；无 skip/xfail）。新增 `pages/screen/useScreenLiveWindow.test.tsx` 4 例（realtime 失效并触发 onEvent、24h/30d 不失效、合并期切 24h 取消失效、未传 window 旧行为保留）与 `pages/screen/dashboardsDefaults.test.ts`（6 个 dashboards 方法默认 `window=realtime`、显式窗口优先）；更新 `realtime.test.ts`（默认 realtime 与非法值回退 21 例）与 `components/ScreenRealtimeUi.test.tsx`（默认实时/历史窗口 URL 写入与移除 9 例）。 |
| `rm -rf dist && npm run build` | exit 0（2667 modules，仅 chunk 体积提示）；`dist/assets/index-CuZ1C53V.css 94.08 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-h-f6WRl4.js 1,823.56 kB`。 |

### 14.3 隔离真实后端浏览器 E2E
- **环境**：临时目录 `output/capture/t78-tmp/data` 下独立 SQLite（`NDR_DATA_DIR` / `NDR_DATABASE_URL`、`NDR_SEED_DEMO=true`、`NDR_ENV=development`、`NDR_DEMO_MODE=true`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`、`PYTHONDONTWRITEBYTECODE=1`），仅对隔离库管理员置 `must_change_password=0`；隔离后端 `127.0.0.1:8000`（uvicorn）与前端 `127.0.0.1:5173`（vite）；Playwright + Chrome，1440×900 玄青曜黑；正式 `data/ndr.db` 与 `admin` 未触碰。
- **默认路由（无 `?window`）**：`/screen/overview`、`/screen/topology`、`/screen/geo`、`/screen/attack-chain`、`/dashboard` 五条路由均 `rtPressed=true`、`boundary=false`、`docW=innerW=1440`，`dashboards` 请求仅 `window=realtime`；7.2s 采样内 primary 请求数分别为 5/4/5/4/5（3s 轮询叠加 WS 推送失效），`realtime-status` 4–5 次；全程 `errors=[]`。
- **切换 24h（等待 2.2s 后点击，观察 9s）**：
  - `/screen/overview`：点击后 18ms 有一条点击瞬间在途的 `window=realtime` 轮询返回，60ms 发出切换请求 `window=24h`；此后 9s 内无新的 overview/traffic 请求（`late_primary_requests=0`）；`realtime-status` 仍约每 3s 轮询（3 次）。刷新后 URL 保持 `/screen/overview?window=24h`、`pressed24=true`、所有 primary 请求为 `window=24h`。
  - `/dashboard`：点击后 63ms 发出 `overview?window=24h`，此后 9s 内无额外 overview 请求（`late_primary_requests=0`）；`realtime-status` 3 次（常驻区独立轮询）。刷新后 URL 保持 `/dashboard?window=24h`、`pressed24=true`、仅 `window=24h` 请求。
  - 结论：切换后不再存在约 3s 的主数据轮询；观测到的 3s 请求仅属于独立的 `realtime-status` 状态区。额外 3 次重复切换探针（`ws_probe.py`/`ws_probe3.py`）同样在点击后仅出现约 68–75ms 的一次 overview+traffic（24h），9s 内无额外 primary；WS `stats.tick` 帧约每 5s 到达且不再触发非实时查询失效。
- **非法窗口回退**：`?window=15m` 在 overview 与 dashboard 均 `rtPressed=true`、所有 dashboards 请求为 `window=realtime`、URL 保留 `?window=15m`、无错误（当前实现，未做重定向改写）。
- **矩阵**：4 主题（玄青曜黑/皓月霜白/鎏金玄夜/青岚碧影）× 3 视口（1366×768、1440×900、1920×1080）× 5 路由 = **60 格**全部 `MATRIX_OK`；`matrix_count=60, matrix_overflow=0, matrix_boundary=0, matrix_rt_not_true=0, matrix_wait=0, errors=[]`。首轮唯一偶发慢格（liujin 1920 topology 7s 等不到实时更新文案）复测通过：`wait=null`、`elapsed_ms=1055`、`rtPressed=true`、`docW=innerW=1920`、`windows=['realtime']`、`boundary=false`、`errors=[]`。
- **已目视截图**：`t78-overview-default-realtime-1440-xuanqing.png`、`t78-dashboard-default-realtime-1440-xuanqing.png`、`t78-attack-chain-default-realtime-1440-xuanqing.png`、`t78-overview-24h-reloaded-1440-xuanqing.png`（24h 徽标选中、24h 快照）、`t78-dashboard-24h-reloaded-1440-xuanqing.png`、`t78-topology-liujin-1920-retry.png` 均正常。

### 14.4 本轮截图（`output/capture/`，`t78-*.png` 共 18 张）
- **默认实时**：`t78-overview-default-realtime-1440-xuanqing.png`、`t78-topology-default-realtime-1440-xuanqing.png`、`t78-geo-default-realtime-1440-xuanqing.png`、`t78-attack-chain-default-realtime-1440-xuanqing.png`、`t78-dashboard-default-realtime-1440-xuanqing.png`、`t78-dashboard-default-realtime-1920-xuanqing.png`。
- **窗口切换与回退**：`t78-overview-15m-fallback-realtime-1440-xuanqing.png`、`t78-overview-24h-1440-xuanqing.png`、`t78-overview-24h-reloaded-1440-xuanqing.png`、`t78-dashboard-24h-1440-xuanqing.png`、`t78-dashboard-24h-reloaded-1440-xuanqing.png`。
- **主题与视口矩阵**：`t78-overview-xuanqing-1440.png`、`t78-overview-haoyue-1440.png`、`t78-overview-liujin-1440.png`、`t78-overview-qinglan-1440.png`、`t78-overview-xuanqing-1366.png`、`t78-overview-xuanqing-1920.png`、`t78-topology-liujin-1920-retry.png`。

### 14.5 未验证边界与清理
- **未验证边界**：(1) 隔离环境为 Windows + `NDR_DEMO_MODE=true`，`/dashboards/realtime-status` 必然为 `degraded`（`non_linux_platform`/`demo_mode`/`no_live_task`），`live` 状态分支仅由 Vitest 覆盖；(2) 历史窗口下大屏 `ScreenLayout` 既有 15s 软刷新未在 9s 观察窗内单独计数（仅确认无 3s 轮询、无 primary 请求）；(3) 生产 nginx 反代部署与实机包升级不在本轮范围（由发布/部署任务覆盖）；(4) 60 格矩阵为单次扫描 + 慢格复测，不构成高频多次压力结论。
- **清理**：临时目录 `output/capture/t78-tmp`、隔离后端/前端后台作业与 5173/8000 监听均已清理；仅保留 `output/capture/t78-*.png` 18 张；正式 `data/ndr.db` 与 `admin` 未改动；测试脚本于 `PYTHONDONTWRITEBYTECODE=1` 环境运行，无新增 pyc。

---

## 15. T70 环境门控引导：系统设置锁定/409 友好化与响应处置 live 门控（2026-12-16）

### 15.1 改动摘要
- **类型与 API 消费**：`types/api.ts` 增加 `EnvGate`，`SettingListResponse.env_gates`、`SettingItem.env_gate`、`SystemFeatures.env_gates`；`SystemSettingsTab` 消费 `/system/settings` 的 `env_gates`，响应处置页面通过只读 `/system/info` 的 `features.env_gates` 判断门控生效态。
- **共享引导组件**：新增 `frontend/src/pages/system/EnvGateGuide.tsx`（工具函数 + `useEnvGates` + `EnvGateGuidePanel`），统一渲染环境变量/设置项/双门控状态标签、启用步骤、可复制命令（`CopyButton`，不含任何凭据）、刷新按钮与系统设置分类链接。
  - env 未启用（或门控数据未知）：显示完整环境变量启用步骤与 `echo 'NDR_*_ENABLED=true' >> /opt/sulan-ndr/ndr.env` / `sudo ndrctl restart` 命令；未知门控显示「读取中」不冒充已启用。
  - env 已启用、设置项未开启（pending）：仅提示「环境变量已启用，还需开启设置项：<setting_key>」，只显示去系统设置开启并保存的步骤，不再显示写环境变量命令/`howto`，避免误导。
  - 服务端 409（`LIVE_MODE_DISABLED` / `HOST_OPS_DISABLED`）：优先按完整启用指引展示（不被本地缓存中的旧 `env_enabled=true` 覆盖），以 `role=alert` 呈现服务端错误码/消息，并带刷新与设置链接。
- **系统设置**：`SystemSettingsTab.tsx` 分类支持 `?category=response|host` 深链；受门控键在 `env_enabled=false` 或门控数据缺失时锁定（`disabled` + `环境门控 · 未启用` 标签 + `aria-describedby` 说明），锁定键不进入 dirty 与保存 payload；仅修改其他设置可正常保存且不触发 409。env 已启用/设置未开启时键可编辑，保存后转「双门控已生效」；env 已启用但设置未开启时行内提示「双门控待生效」。收到 `409 LIVE_MODE_DISABLED`/`HOST_OPS_DISABLED` 时显示 `settings-env-gate-409` 友好面板、不显示原始「保存失败：」横幅、保留未保存草稿、重取 settings 与 system info 刷新门控；非门控错误仍显示普通保存失败横幅。
- **响应处置（Firewalls/Vendors/Actions/Policies）**：
  - `FirewallsTab.tsx`：页面顶部与新建/编辑弹窗内按 `liveResponseEffective(gates)` 显示引导或「双门控已生效」提示；`live` 模式选项在门控未生效时禁用并标注「需先启用双门控」，强行切到 live 时显示阻断说明并禁用保存；模拟设备与 `simulated` 模式保持可用；409 转为 `firewalls-env-gate-409` 面板并保留表单；修复两处 JSX 字面量 `$` 花括号渲染缺陷。
  - `VendorsTab.tsx`：门控未生效时展示 `vendors-env-gate-guide`，生效后展示「实时联动双门控已生效」提示；修复计数 JSX 字面量缺陷。
  - `ActionsTab.tsx`：新建动作弹窗中 live 响应设备/绑定实时设备的策略选项在门控未生效时禁用并标注，host 动作（隔离/恢复主机）在 `host_ops_enabled` 未生效时禁用；强制切换后显示阻断说明并禁用提交；审批弹窗对 live/host 动作显示对应门控引导或已生效警示；409 转为友好面板并保留目标值/表单；修复策略绑定实时设备的检测：后端策略行仅返回 `device_id`（无 `firewall_device_id`），前端统一按 `policy.firewall_device_id ?? policy.device_id` 查找设备。
  - `PoliciesTab.tsx`：策略绑定 live 设备且非演练/绑定 host 动作时按对应门控禁用选项并显示阻断说明与引导；保存 409 转为 `policies-env-gate-409` 友好面板并保留名称/表单。
- **可访问性**：`components/ui/Form.tsx` 的 `Switch` 透传 `aria-describedby`，锁定项说明与开关建立关联。

### 15.2 新增/更新测试与门禁（工作目录 `src/frontend`）
- 新增：`pages/system/EnvGateGuide.test.tsx`（11 例：工具函数、未启用三步引导与命令、409 alert、未知门控读取中、已生效标签、pending 只提示设置项且无命令、409 优先完整指引）、`pages/system/SystemSettingsTab.envGates.test.tsx`（6 例：锁定不 dirty 且仅保存其他键、env 开启后可编辑并刷新解锁、409 友好引导保留草稿并重取门控、已生效无锁定指引、非门控错误仍普通横幅、门控数据缺失保守锁定）、`pages/response/ResponseGates.test.tsx`（7 例：Vendors/Firewalls/Actions/Policies 在 env 关闭下的禁用与引导、门控生效时 live 可用、409 友好引导保留表单/目标值/名称）。
| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**52 个测试文件 / 422 个用例全部通过**（约 18.16s；无 skip/xfail） |
| `rm -rf dist && npm run build` | exit 0（2668 modules，仅 chunk 体积提示）；`dist/assets/index-DP4RmJvK.css 94.37 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-B9Cl7Gh8.js 1,842.83 kB` |

### 15.3 隔离真实后端浏览器 E2E
- **环境**：临时目录 `output/capture/t70-tmp/data` 下独立 SQLite（`NDR_DATA_DIR` / `NDR_DATABASE_URL`、`NDR_SEED_DEMO=true`、`NDR_ENV=development`、`NDR_DEMO_MODE=true`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`、`PYTHONDONTWRITEBYTECODE=1`），仅对隔离库管理员置 `must_change_password=0`；隔离后端 `127.0.0.1:8000`（uvicorn）与前端 `127.0.0.1:5173`（vite），Playwright + Chrome，1440×900 玄青曜黑；正式 `data/ndr.db` 与 `admin` 未触碰。
- **隔离库测试数据**：仅向隔离库注入 live 防火墙 id=90（「T70 实时防火墙」，`huawei_usg`/`mode=live`）与绑定它的策略 id=90（「T70 实时策略」，`device_id=90`）；种子设备 id=1 为 simulated，种子策略 id=1/2 绑定 id=1。
- **env 关闭轮（`e2e_off.py`）**：45 项检查全部通过（`DONE total=45 failed=0`），浏览器 pageerror/console error 均为 0。覆盖：设置页门控行锁定、开关禁用、`aria-describedby`、引导步骤/命令、点击锁定开关不变更；仅修改 `response.require_approval` 保存 PUT 200 且请求体不含锁定键；host 分类门控同样锁定；防火墙页 live 选项禁用与弹窗阻断说明、模拟模式可用；厂商页引导与计数正常；动作/策略弹窗 live 设备与 host 动作禁用说明、强制选择后阻断并禁用提交；直接调用后端 `PUT /system/settings` 保存 `response.live_enabled=true` 返回 409 `LIVE_MODE_DISABLED`。
- **主题×视口矩阵（env 关闭）**：4 主题（玄青曜黑/皓月霜白/鎏金玄夜/青岚碧影）× 3 视口（1366×768、1440×900、1920×1080）× 5 路由（`/system?tab=settings&category=response`、`/response?tab=firewalls|vendors|actions|policies`）= **60 格**，全部无错误边界、`docW<=innerW+1`、0 pageerror、0 console error（`DONE count=60 failed=0`）。
- **env 开启轮（`e2e_on.py`，仅 `NDR_RESPONSE_LIVE_ENABLED=true`，host 环境变量仍关闭）**：32 项检查全部通过（`DONE total=32 failed=0`，pageerror/console error 0）。设置页门控解锁、标签「双门控待生效」、行内可保存提示、pending 引导仅提示还需开启 `response.live_enabled` 且无写环境变量命令；开启 `response.live_enabled` PUT 200 后显示「双门控已生效」、服务端 effective=true；`host.ops_enabled` 仍锁定；防火墙页无锁定引导、live 选项可用、弹窗显示双门控已生效且可提交；厂商页显示实时联动双门控已生效；动作/策略弹窗 live 设备与绑定实时设备的策略可用且不被阻断，host 隔离动作仍禁用并显示主机门控引导；随后将 `response.live_enabled` 关回 false（200，回到双门控待生效）供 stale 测试。
- **陈旧门控 409 真实 UI（`e2e_stale409.py`）**：14 项检查全部通过（`DONE total=14 failed=0`）。流程：env 开启且设置未开启时页面上先打开 `response.live_enabled` 草稿（已修改 1 项）→ 外部将隔离后端重启为 env 关闭；为模拟缓存/网络滞后，测试用 Playwright `page.route` 将期间页面发出的 `GET /system/settings` 固定返回重启前快照（其余请求包括 PUT 均直连真实后端）→ 页面点击保存，真实 `PUT /system/settings` 返回 **409** → 页面以 `settings-env-gate-409` `role=alert` 显示「服务端返回门控未启用（LIVE_MODE_DISABLED）」及完整环境变量启用步骤/命令，无「保存失败：」提示，原开关草稿（`aria-checked=true`）保留 → 放开设置 GET 并点击引导中的「刷新门控状态」，页面重取到 env 关闭状态，行变为「环境门控 · 未启用」且开关禁用，草稿值仍保留但不再可提交；无 pageerror、无 ErrorBoundary、无横向溢出（`docW=innerW=1440`）。控制台仅出现本次人为重启期间后端不可用与 409 的浏览器网络资源日志（2 条 500 与 1 条 409），非前端未捕获错误。

### 15.4 本轮截图（`output/capture/t70-*.png`，共 27 张）
- **env 关闭**：`t70-settings-env-off-response-1440-xuanqing.png`、`t70-settings-env-off-host-1440-xuanqing.png`、`t70-firewalls-env-off-modal-1440-xuanqing.png`、`t70-vendors-env-off-1440-xuanqing.png`、`t70-actions-env-off-modal-1440-xuanqing.png`、`t70-actions-env-off-host-blocked-1440-xuanqing.png`、`t70-policies-env-off-modal-1440-xuanqing.png`、`t70-policies-env-off-host-blocked-1440-xuanqing.png`。
- **env 开启**：`t70-settings-env-on-pending-1440-xuanqing.png`（pending 引导/双门控待生效）、`t70-settings-env-on-effective-1440-xuanqing.png`、`t70-firewalls-env-on-1440-xuanqing.png`、`t70-firewalls-env-on-modal-1440-xuanqing.png`、`t70-vendors-env-on-1440-xuanqing.png`、`t70-actions-env-on-modal-1440-xuanqing.png`、`t70-policies-env-on-modal-1440-xuanqing.png`。
- **主题×视口矩阵**：`t70-settings-env-off-1366-xuanqing.png`、`t70-firewalls-env-off-1366-xuanqing.png`、`t70-vendors-env-off-1366-xuanqing.png`、`t70-actions-env-off-1366-xuanqing.png`、`t70-policies-env-off-1366-xuanqing.png`、`t70-settings-env-off-{haoyue,liujin,qinglan}-1440.png`、`t70-{firewalls,actions,policies}-env-off-1440-xuanqing.png`。
- **陈旧门控 409**：`t70-settings-env-off-stale-409-1440-xuanqing.png`。

### 15.5 未验证边界与清理
- **未验证边界**：(1) 隔离后端为 Windows 本地演示环境，真实防火墙设备在 live 模式下未外联测试，仅验证门控解锁、选项可用、保存阻断/引导与 dry-run/模拟路径；(2) 陈旧 409 场景通过 Playwright 路由冻结 `GET /system/settings` 模拟网络/缓存滞后，真实后端 409 与后续刷新锁定均为真实响应；真实环境中 React Query 重取可能更早刷新门控使页面直接锁定而不发起 409；(3) 仅在 1440×900 玄青曜黑下执行完整交互 E2E，其余主题/视口以 60 格矩阵（无边界/无横向溢出/无 console 错误）覆盖；(4) 生产构建仅完成本地 `npm run build`，未在本任务重新部署到实机或验证 nginx 生产反代（交由发布部署流程）。
- **清理**：临时目录 `output/capture/t70-tmp`（含隔离库、脚本、随机口令文件、结果 JSON）与隔离后端/前端后台作业及 5173/8000 监听均已清理；仅保留 `output/capture/t70-*.png` 27 张；未修改后端代码、`data/ndr.db` 与正式 `admin`。
---

## 16. T71 正式版（release）隐藏演示入口与内置升级源展示（2026-12-16）

### 16.1 改动摘要
- **版本判定**：新增 `frontend/src/lib/edition.ts`（`normalizeEdition` / `buildEditionFromEnv` / `resolveEdition` / `editionFromSystemInfo` / `useEditionStore` / `loadEdition` / `useIsReleaseEdition` / `editionLabel`）。构建默认 `PROD → release`（`VITE_EDITION` 优先），`main.tsx` 在 `createRoot` 前异步读取公共 `/version`（缺失时回退 `/health`）的 `edition`，加载失败保留构建默认；`types/api.ts` 增量声明 `HealthStatus.edition`、`VersionInfo.edition`、`SystemInfo.edition`、`app.edition`、`SystemFeatures.demo_features`。
- **登录与关于**：`LoginPage.tsx` 仅在非 release 时请求 `/health` 并显示演示环境/初始账号提示，release 下不请求 `/health`、不显示初始密码文件提示；`AboutPage.tsx` 以服务端 edition 优先（回退构建/客户端），release 隐藏 `demo_mode`/`simulated_capture` 功能行与「模拟」徽标，版本信息增加「正式版（release）/ 标准版」，安全边界改为正式文案（静态分析/受控沙箱，不执行真实样本）。
- **系统设置与 GeoIP**：`SystemSettingsTab.tsx` 在 release 下从分类列表过滤 `demo` 分类，`?category=demo` 回退到「站点与品牌」；`GeoipTab.tsx` 在 release 下不请求演示数据（`demoQ` 禁用、列表参数剥离 `is_demo`、保存不带 `is_demo`）、隐藏「演示数据记录」卡片/演示筛选/演示开关/演示标签，保持 3 列 KPI 布局。
- **采集/日志/沙箱/分布式/大屏**：`CapturePage.tsx`、`captureHealth.ts`、`CaptureHealthPanel.tsx`、`TasksTab.tsx`、`PcapsTab.tsx`、`FlowsTab.tsx` 在 release 隐藏演示模式横幅、演示任务/演示种子/演示选项与文案，健康状态 `demo` 显示为「内置回放」，判定规则与处置指引不再出现「演示/模拟」；`CaptureHealthPanel.tsx` 新增 `displayHealthNote(note, release)` 对后端旧版 `PCAP 回放/演示模式` 健康说明做等价清洗（standard 原样）。`LogsSourcesTab.tsx`、`SandboxTab.tsx`、`DistributedPage.tsx`、`NodesTab.tsx` 隐藏演示日志源/演示节点/演示 Tag/演示筛选与模拟引擎选项（沙箱 `simulated` 在 release 显示「兼容分析引擎」，结果说明为降级分析引擎）；`GeoPage.tsx`、`OverviewPage.tsx` 在 release 隐藏演示 GeoIP 标记与演示数据源标签。
- **内置升级源**：`types/ops.ts` 增量声明 `UpgradeSource.is_builtin/builtin_key/source_kind/target_kind/display_name/adapter` 与 `UpgradeSummary.builtin_source_count/custom_source_count`；`SignatureUpgradeTab.tsx` 内置源显示「内置源」标签、无删除按钮且删除函数拒绝内置源；编辑弹窗标题「编辑内置升级源 · <名称>」，仅 `enabled` / `auto_update` / `interval_minutes` 可编辑，名称/类型/URL/镜像/鉴权/TLS/代理字段禁用并给出锁定说明，保存 payload 仅提交允许字段；汇总 Banner 对内置源就绪态显示「内置升级源已就绪」，不再显示「未配置可用的升级源」提醒。
- **保留语义**：防火墙模拟模式（simulated）、主机运维非 Linux 降级（simulated:true/executed:false）、模拟演练/审批流程等合法「模拟」语义保持不变。

### 16.2 新增/更新测试与门禁（工作目录 `src/frontend`）
- 新增：`lib/edition.test.ts`（9 例：edition 归一/构建默认/服务端优先回退/加载顺序与失败降级）、`pages/capture/captureRelease.test.tsx`（release 原因/指引清洗、`CaptureHealthPanel` release 无演示/模拟、`displayHealthNote` 清洗）、`pages/intel/SandboxTab.release.test.tsx`（2 例：无模拟引擎选项与模拟标签、降级结果说明）、`pages/detection/SignatureUpgradeTab.builtin.test.tsx`（2 例：内置源就绪 Banner/无删除/编辑弹窗锁定字段且仅提交允许字段）。
| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**56 个测试文件 / 439 个用例全部通过**（无 skip/xfail） |
| `rm -rf dist && npm run build` | exit 0（2669 modules，仅 chunk 体积提示）；`dist/assets/index-DP4RmJvK.css 94.37 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-CJbAQavb.js 1,850.23 kB` |

### 16.3 隔离 release 真实后端浏览器 E2E（`output/capture/t71-tmp/e2e_release.py`，结果 `e2e-release-result.json`）
- **环境**：临时目录 `output/capture/t71-tmp/data` 独立 SQLite（`NDR_DATA_DIR` / `NDR_DATABASE_URL`、`NDR_EDITION=release`、`NDR_SEED_DEMO=false`、`NDR_DEMO_MODE=false`、`NDR_ENV=development`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`、`PYTHONDONTWRITEBYTECODE=1`），隔离库管理员 `must_change_password=0`；隔离后端 `127.0.0.1:8000`（uvicorn）与 `127.0.0.1:4173`（`vite preview` 服务本轮 `npm run build` 产物 `index-CJbAQavb.js`）；Playwright + Chrome；正式 `data/ndr.db` 与正式 `admin` 未触碰。
- **未登录登录页（`login.release`）**：8 项全部通过——无「演示环境/初始账号」、无 `NDR_INITIAL_ADMIN_PASSWORD`/`initial_admin_password`、无「演示模式」、登录表单存在、无横向溢出、无错误边界、无 `/demo` API 请求、未请求 `/health`。登录页矩阵 4 主题 × 3 视口（1366×768/1440×900/1920×1080）12 格无溢出/无错误边界/无演示文案/无 console 错误。
- **已登录路由检查（13 项全部 `pass=true`，`errors=[]`，`demo_requests=[]`）**：
  - `/about`：无「演示模式/模拟采集/合成模拟数据」，含「正式版（release）」与正式安全边界文案。
  - `/system?tab=settings&category=response` 与 `?category=demo`：无「演示模式」，无任何含「演示」的分类 tab（`?category=demo` 回退列出「站点与品牌」等分类）。
  - `/system?tab=geoip`：无「演示数据记录/标记为演示数据/按演示数据筛选/演示数据」，显示「归属地记录」；仅内置离线库（`0/0` 生效记录）。
  - `/capture`：无「演示模式/演示任务/演示种子/演示」，含「采集与解析」；打开「创建采集任务」弹窗无 `#ct-mode option[value=demo]` 且弹窗无「演示」；后端旧 `PCAP 回放/演示模式` 健康说明已清洗为 `PCAP 回放`。
  - `/logs?tab=sources`：无演示文案；「新建日志源」弹窗无 `option[value=demo]`。
  - `/intel?tab=sandbox`：无「演示/模拟引擎/仅用于流程演示」，`option[value=simulated]` 数量 0、`aria-label` 含「是否模拟」数量 0，`simulated` 记录显示为兼容分析引擎。
  - `/distributed`：无「演示节点/演示数据」；`/screen/geo?window=realtime`、`/screen/overview?window=realtime`、`/dashboard`：无演示数据/演示模式/演示种子文案；`/screen/geo` 不再标注演示 GeoIP。
  - `/detection?tab=upgrade`：`ready_banner=true`（当前隔离库内置源已配置，显示「升级通道就绪 ready / 已配置可用的升级源」；「内置升级源已就绪」仅在无可用源但有内置源时出现），无「未配置可用的升级源/演示」；`内置源` 行 2 条、来源表「删除」按钮 0 个；编辑首条内置源弹窗标题「编辑内置升级源 · ET Open 公开威胁规则库（IPS）」，`lock_note=1`，`name/url/kind/mirror/auth/proxy` 全部 disabled、`interval` 可编辑。
- **主题×视口矩阵**：`/login`（12 格）+ `/about`、`/capture`、`/detection?tab=upgrade`、`/screen/overview?window=realtime`（4 路由 × 4 主题 × 3 视口 = 48 格）共 **60 格**，`matrix.total=60, failed=[], errors=[]`；每格断言无横向溢出、无错误边界、无演示文案、无 `/demo`/`is_demo` API 请求。
- **脚本时序加固**：`wait_settled` 改为等待 `document.body.innerText` 可见文本（先等 SessionBootstrap「正在验证会话…」消失）再校验目标文本，并捕获等待异常交由断言记录；避免硬导航时的瞬时 splash 造成误报。

### 16.4 本轮截图（`output/capture/t71-*.png`，共 19 张）
- **登录页**：`t71-login-release-1440-xuanqing.png`、`t71-login-release-1440-haoyue.png`、`t71-login-release-1440-liujin.png`、`t71-login-release-1440-qinglan.png`、`t71-login-release-1366-xuanqing.png`、`t71-login-release-1920-xuanqing.png`。
- **已登录页面**：`t71-about-release-1440-xuanqing.png`、`t71-settings-release-1440-xuanqing.png`、`t71-geoip-release-1440-xuanqing.png`、`t71-capture-release-1440-xuanqing.png`、`t71-capture-create-release-1440-xuanqing.png`、`t71-logs-release-1440-xuanqing.png`、`t71-sandbox-release-1440-xuanqing.png`、`t71-distributed-release-1440-xuanqing.png`、`t71-screen-geo-release-1440-xuanqing.png`、`t71-screen-overview-release-1440-xuanqing.png`、`t71-dashboard-release-1440-xuanqing.png`、`t71-signature-builtin-1440-xuanqing.png`、`t71-signature-builtin-edit-1440-xuanqing.png`。

### 16.5 未验证边界与清理
- **未验证边界**：(1) 真实后端浏览器 E2E 仅运行 `NDR_EDITION=release`；`standard` 形态由既有单测（默认 edition store = standard）与新增单测覆盖，未另起 standard 后端做浏览器 E2E；(2) 正式形态下 `/health` 仍可能返回带有「演示模式」字样的降级说明（后端行为，不在本轮范围），前端由 `displayHealthNote` 在展示层清洗（单测 + 实机 `/capture` 验证）；(3) 仅 1440×900 玄青曜黑执行完整交互 E2E（含弹窗/编辑），其余主题/视口由 60 格矩阵覆盖（无错误边界/无横向溢出/无演示文案）；(4) 未在生产 nginx 实机重新部署；未重新打包发布包（由后续发布任务执行）；(5) 升级源网络拉取/内置源 409 行为未在本轮 E2E 中触发（前端禁用/锁定与 payload 由单测和真实后端编辑弹窗检查覆盖，删除按钮不渲染）。
- **清理**：临时目录 `output/capture/t71-tmp`（含隔离 SQLite、随机口令文件、脚本、日志、结果 JSON）与本轮隔离后端/预览后台作业及 8000/4173 监听已清理；仅保留 `output/capture/t71-*.png` 19 张；后端代码、构建/部署脚本、`data/` 与正式 `admin` 未触碰。
+

## 17. T76 系统内离线整机升级页（2026-12-16）

### 17.1 改动摘要
- **路由与入口**：新增 `/system/upgrade`（`UpgradePage`，`minRole=viewer`，platform 组，图标 `ArrowUpCircle`）；侧栏平台运维组自动出现「系统升级」，`SystemPage` 顶部与 `AboutPage` 顶部新增「系统升级」按钮；`routes.test.ts` 同步（consoleNavRoutes 21、hidden 5、allRoutes 30、有序 `EXPECTED_PATHS` 含 `/system/upgrade`）。
- **页面能力**：
  - 顶部显示当前版本/构建/edition/架构；`supported=false` 时不渲染上传表单，显示原因标签与 CLI 指引（`buildCliGuidance` 按 `not_linux` / `not_installed` / `helper_not_installed` / `helper_inactive` / `layout_invalid` 给出 `sudo ndrctl upgrade --bundle`、`sha256sum`、`install.sh`、`systemctl` 等只读命令，带 `CopyButton`），升级历史仍向管理员展示。
  - 支持时：ZIP 选择 + 文件信息 + 大小/条目数前端校验（`validateZipFile`，限制取 status.limits 并带默认 500 MiB / 1 GiB / 20000 条目）；SHA256 可手填或上传 `.sha256` / `SHA256SUMS`（`resolveShaText` 解析 64 位 hex、按 ZIP 文件名匹配），同时用 Web Crypto 分片计算所选 ZIP 的实际 SHA256（`sha256.ts`，`computeFileSha256` 支持进度与 `AbortSignal`，`sha256Hex` 与 `digestBytes` 分片结果一致），展示匹配/不匹配；不匹配在本地阻止提交并提示「已选文件已保留」，不替代服务端校验。
  - 提交经过 `useConfirmedAction`（action `system.offline_upgrade`、target `system`）：首次 428 自动签发确认令牌并重试同一 `File`，请求头携带 `X-Confirm-Token`；确认弹窗（`ConfirmDialog`）标题「确认执行离线整机升级？」，展示文件名、SHA 前后缀、风险提示与令牌剩余秒数；失败不丢失已选文件，可重试；`describeSubmitError` 将 SHA256_MISMATCH / VERSION_TOO_OLD / PACKAGE_INVALID / UPGRADE_IN_PROGRESS / OFFLINE_UPGRADE_UNSUPPORTED / PAYLOAD_TOO_LARGE 等转为中文可操作文案。
  - 成功提交（202）进入进度卡：阶段、进度条、消息、from→to 版本、已用时间；`useUpgradeJob` 在作业活跃时每 2s 轮询 `GET /system/upgrade/offline/jobs/{id}`，页面隐藏暂停、单次串行不重叠、卸载/切换 abort；服务重启窗口（503/网络失败）退避重试并显示「服务正在重启，等待恢复后继续…」（约 10 分钟上限），恢复后继续到终态并刷新 status / version / jobs；`succeeded` 显示「升级成功，系统已切换到新版本」与新版本（提示可刷新/重新登录），`failed` 展示错误，`rolled_back` 展示「升级失败，已自动回滚」与原版本，管理员可折叠查看 `log_tail`（「查看升级日志摘要（管理员） · N 行」）。
  - 升级历史表（分页、刷新、状态/版本/构建/时间/文件名/SHA256 短截/操作）与详情 Modal（含错误与日志）；viewer 不显示上传表单，提示需管理员；状态文案/色调走语义 token（失败为 cinnabar），沿用 `prefers-reduced-motion`，四主题兼容。
- **API / 类型 / 共享组件**：`api/ops/system.ts` 新增 `offlineUpgradeStatus`、`submitOfflineUpgrade`（multipart：`file`、可选 `sha256` 或 `sha256_file`、确认令牌头）、`offlineUpgradeJobs`、`offlineUpgradeJob`；`types/system.ts` 新增 `OfflineUpgradeCurrent/Package/Limits/Job/JobTarget/JobCurrent/Status/SubmitResponse/JobList`；`types/api.ts` 的 `ConfirmAction` 增加 `'system.offline_upgrade'`。`components/ui/Banner.tsx` 新增 `title` prop（升级页标题式警示/提示）；`components/domain/SectionCard.tsx` 透传 `data-testid`；状态标签通过 `span[data-testid="upgrade-job-status"]` 包裹 `Tag`（`Tag` 组件未改）。
- **拆分模块**：`pages/system/UpgradePage.tsx`（页面与轮询整合）、`sha256.ts`、`upgradeUtils.ts`、`upgradePolling.ts`；UpgradePage 约 1410 行。

### 17.2 新增/更新测试与门禁（工作目录 `src/frontend`）
- 新增：`pages/system/sha256.test.ts`（9 例：标准向量、分片一致、digestBytes、空 Blob、分片进度、中止/中途 abort）、`upgradeUtils.test.ts`（10 例：摘要归一与匹配、单行/SHA256SUMS 解析、错误文案、读文件、短 SHA、ZIP 校验、状态元数据、各 reason CLI 指引、耗时与错误详情格式化）、`upgradePolling.test.ts`（9 例：重启失败判定/退避、轮询间隔、活跃 2s→终态停止、隐藏暂停与恢复、503 退避恢复回调、403 停止重试、卸载 abort 在途、空 jobId 不请求）、`UpgradePage.test.tsx`（10 例：viewer 只读、unsupported 无上传与 CLI 指引、428 确认流程、成功后结果、SHA 不匹配阻止、SUMS+422 保留文件、失败日志展开、回滚结果、重启 503 等待恢复、历史详情、非法 ZIP 与重试）；`routes.test.ts` 同步路由清单。
- 门禁结果：

| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**60 个测试文件 / 477 个用例全部通过**（无 skip/xfail） |
| `rm -rf dist && npm run build` | exit 0（2673 modules，仅 chunk 体积提示）；`dist/assets/index-C-sDVWBK.css 94.45 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-DF49P9e7.js 1,902.28 kB` |

### 17.3 隔离 release 真实后端浏览器 E2E（`output/capture/t76-tmp/e2e.py`，结果 `e2e-result.json`）
- **环境**：临时目录 `output/capture/t76-tmp/data`、独立 SQLite `ndr.db`（`NDR_EDITION=release`、`NDR_SEED_DEMO=false`、`NDR_DEMO_MODE=false`、`NDR_ENV=development`、`NDR_INITIAL_ADMIN_PASSWORD=<隔离测试口令>`、`PYTHONDONTWRITEBYTECODE=1`），隔离库管理员 `must_change_password=0`；隔离后端 127.0.0.1:8000（uvicorn）与 127.0.0.1:4173（`vite preview` 服务本轮 `dist` 的 `index-DF49P9e7.js`）；Playwright + Chrome；隔离口令仅写入 `t76-tmp/.admin_pw`（0600，不打印/不进日志），正式 `data/ndr.db` 与正式 admin 未触碰。
- **真实后端验证**：`/version` 与 `/health` 返回 `edition=release`；`GET /system/upgrade/offline/status` 返回 `supported=false`、`reason=not_linux`、Windows guidance、`current=1.0.0/dev/release/x86_64`、`limits={max_zip_bytes:536870912, max_uncompressed_bytes:1073741824, max_entries:20000}`、`deployment=unknown`；`/system/upgrade/offline/jobs` 真实返回空分页；确认令牌由真实后端 `/system/confirmations` 签发（428 → 令牌 → 带 `X-Confirm-Token` 重试）。
- **结果**：`checks_total=46, checks_pass=46`；`matrix_total=12, matrix_pass=12`；`pageerrors=[]`；控制台仅有预期失败状态资源日志（428 / 409 / 422 / 503），无未捕获异常。覆盖：
  - release 登录页无演示提示/无错误；`/system` 侧栏出现 `/system/upgrade` 链接与「系统升级」入口；`/about` 有「系统升级」按钮与「正式版（release）」。
  - 真实 unsupported 页：原因标签「非 Linux 平台 / Windows」与指引、CLI 命令（`sudo ndrctl upgrade --bundle`、`sha256sum`）、无上传控件、顶部版本、无错误。
  - 路由拦截模拟 supported：表单与 limits 可见；选择 ZIP 后实际 SHA256 计算完成且与输入匹配；确认弹窗出现「确认执行离线整机升级？」「确认令牌有效」与文件名；首次上传返回 428、确认后带 `X-Confirm-Token` 重试（2 次提交）；进度 35%→72%→succeeded「目标版本：2.0.0」；终态后轮询停止；1920 无横向溢出；历史详情含旧作业错误与日志；SHA 不匹配时按钮禁用且不发起上传。
  - 路由拦截模拟重启：连续 503 后显示「服务正在重启，等待恢复后继续」「约 10 分钟」，恢复后 202/succeeded 且 banner 消失、轮询次数 ≥3；模拟 failed 显示错误与 `log_tail`（health check timeout 45s、restored backup）；模拟 rolled_back 显示「升级失败，已自动回滚」「原版本 1.0.0」。
  - 路由拦截模拟冲突：首次 409 `UPGRADE_IN_PROGRESS` 文案含「已有升级作业正在进行中」「upg-active-999999999999」并保留已选文件；再次提交 422 `SHA256_MISMATCH` 文案含「SHA256 校验不匹配」「已选文件已保留」并保留文件。
  - 矩阵 12 格（4 主题 × 3 视口 × real unsupported + mocked supported）：无错误边界、无横向溢出、无 pageerror。

### 17.4 本轮截图（`output/capture/t76-*.png`，共 17 张，已用拼图目视抽查）
- `t76-unsupported-real-1440-xuanqing.png`、`t76-unsupported-real-1366.png`、`t76-unsupported-real-1920.png`、`t76-unsupported-real-1440-haoyue.png`、`t76-unsupported-real-1440-liujin.png`、`t76-unsupported-real-1440-qinglan.png`
- `t76-supported-form-1440-xuanqing.png`、`t76-confirm-dialog-1440-xuanqing.png`、`t76-progress-installing-1440-xuanqing.png`、`t76-result-succeeded-1440-xuanqing.png`、`t76-result-succeeded-1920-xuanqing.png`、`t76-history-detail-1440-xuanqing.png`、`t76-restart-waiting-1440-xuanqing.png`、`t76-result-failed-1440-xuanqing.png`、`t76-result-rolledback-1440-xuanqing.png`、`t76-hash-mismatch-1440-xuanqing.png`、`t76-conflict-409-1440-xuanqing.png`

### 17.5 未验证边界与清理
- **未验证边界**：(1) 真实 Linux 主机 + root 升级助手执行站内整机升级（停服务、原子切换、回滚、重启恢复）未在 Windows 开发机实机执行；本轮真实后端只验证 `supported=false` 的 not_linux 形态、状态/历史查询与确认令牌签发，supported/queued/运行中/成功/失败/回滚/重启恢复/409/422 路径通过 Playwright 路由拦截按 T74 契约模拟响应并用真实确认令牌走确认流程；(2) viewer/只读视角、403/隐藏入口由组件单测覆盖，未另起 viewer 浏览器会话；(3) 大文件 WebCrypto 分片与进度仅单测（E2E ZIP 829B）；(4) 1920 成功结果仅校验无横向溢出，完整交互与主题矩阵截图覆盖 1440/1366/1920；(5) 未在生产 nginx 实机部署、未重新打包发布包（由后续发布任务执行）；(6) E2E 期间后端重启的 503/428/409/422 资源日志属于预期错误路径。
- **清理**：临时目录 `output/capture/t76-tmp`（含隔离 SQLite、临时口令文件、脚本、日志、测试 ZIP、结果 JSON）、本轮隔离后端/预览后台作业与 8000/4173 监听已清理；仅保留 `output/capture/t76-*.png` 17 张；本轮未改后端/部署构建脚本，`data/` 与正式 admin 未触碰，无本轮新增 pyc。

## 18. T80 IOC 情报源页面（内置源展示、同步/测试与自定义源管理，2026-12-16）

### 18.1 改动摘要
- **入口与页签**：`src/frontend/src/pages/intel/IntelPage.tsx` 在「IOC 库」之后新增「IOC 情报源」页签（`value='feeds'`，`Rss` 图标，`useTabParam` 同步 URL `/intel?tab=feeds`），说明文案补充批量订阅的情报源；挂载 `IocFeedsTab`。`IocTab` 增加来源筛选联动：`IOC_DEFAULTS.source=''`，URL `/intel?tab=iocs&source=feed` 自动作为 `listIocs` 的 `source` 查询参数，显示「来源筛选 · feed（批量订阅入库）」标签并可一键清除（`清除来源筛选`）。
- **API 与类型**：`src/frontend/src/api/ops/intel.ts` 新增 `listIocSources`、`createIocSource`、`updateIocSource`、`deleteIocSource`、`testIocSource`、`syncIocSource`（均 `POST /intel/ioc-sources/{id}/test|sync`）、`syncAllIocSources`（`POST /intel/ioc-sources/sync-all`，支持 `due_only`）；`src/frontend/src/types/ops.ts` 新增 `IocSourceKind`、`IocSourceSyncStatus`、`IocSourceSyncCounts`、`IocSource`、`IocSourceListResponse`、`IocSourceTestResult`、`IocSourceSyncResult`、`IocSourceSyncAllItem`、`IocSourceSyncAllResult`。字段与 T79 契约对齐（builtin_key/builtin/kind、last_sync_*、last_sync_counts、next_due_at、last_error 等）。
- **IOC 订阅源页面**：新增 `pages/intel/IocFeedsTab.tsx` 与纯函数模块 `pages/intel/feedsUtils.ts`（排序、格式/等级/TLP 文案、间隔显示、统计 0 与缺失区分、标签解析、URL/表单校验、`parser_config` JSON 校验、`buildFeedPayload`、凭据脱敏、同步结果摘要、同步警告文案）。
  - 顶部说明「内置 IOC 订阅源（批量入库）」与「情报源配置（IntelProvider 按指标实时查询）」的区别；`auto_sync_enabled=false`（如 `NDR_INTEL_FEED_AUTO=0`）时显示调度关闭提示；统计卡显示总数、已启用、自动同步、最近同步失败（加载/错误为「—」）。
  - 列表内置源置顶（`sortFeedSources`）、「内置」徽标、中文名称/说明、格式、威胁类型/等级/置信度/TLP、标签、订阅地址/主页外链（仅 http(s)，`noopener noreferrer`）、许可证/归属、同步间隔、最近同步（相对/绝对时间与状态）、下次同步、HTTP 状态与耗时、上次同步统计 10 项（缺失为「—」，真实 0 显示 0）、脱敏后的 `last_error`。内置源不显示删除按钮，显示「内置源不可删除」；自定义源显示删除按钮。管理员可用卡片内开关切换启用/自动同步（真实 PATCH），查看只读「测试」「立即同步」「编辑」「删除」；viewer/非管理员不渲染任何写操作与开关（只显示只读提示），但保留「查看入库 IOC」跳转。
  - 新建/编辑弹窗：自定义源字段包含名称、格式（lines/hosts/ips/domains/urls）、URL（http/https 校验与服务端出站提示）、间隔（5–10080 分钟）、启用/自动同步、威胁类型/等级/置信度/TLP、标签、许可证、主页、归属、说明、解析器配置 JSON 对象；编辑内置源时 URL/格式禁用并提示锁定，提交载荷仅包含运营字段（不发送 `url`/`format`/`kind`/`builtin_key`）；校验错误就地显示并保留输入，422 `fieldErrors` 回填字段，失败不清空表单。
  - 测试调用 `POST /test` 只读探测并展示结果摘要（HTTP、解析/非法行/跳过/注释/重复、耗时、脱敏 message/error_code），不写入 IOC；同步调用 `POST /sync`，进行中按钮 loading 且防重复，409 `SYNC_IN_PROGRESS` 转为行内友好提示并恢复按钮；成功后展示「立即同步完成，IOC 库已刷新」与统计，刷新 `ioc-sources`/`iocs`/`stats` 查询，并可通过「查看入库 IOC」跳转 `/intel?tab=iocs&source=feed`；「同步全部启用源」展示逐项成功/失败汇总并脱敏失败原因，失败显示页面错误。删除自定义源经 `ConfirmDialog` 二次确认后调用 DELETE 并刷新。
  - 空值安全：`items` 为 null/undefined、`last_sync_counts` 缺失或混入异常值均不崩溃；loading 显示骨架，列表请求失败显示 `OpsErrorBanner` 与重试；全部使用语义 token，无 `dangerouslySetInnerHTML`，无外部 CDN。

### 18.2 新增测试与门禁（工作目录 `src/frontend`）
- 新增：`pages/intel/feedsUtils.test.ts`（7 例：内置排序与空值、状态/间隔/格式/0 与缺失、URL/标签/parser JSON、内置载荷剔除锁定字段与自定义载荷、表单校验与 sourceToFeedForm、错误脱敏含 Bearer/Basic、同步结果摘要成功/失败）、`pages/intel/IocFeedsTab.test.tsx`（11 例：内置置顶徽标无删除与 last_error 脱敏、viewer 只读隐藏写控件、管理员启停/自动同步 PATCH 与刷新、编辑内置锁定与载荷、新建校验/422 保留输入/成功载荷、测试与同步结果/刷新/跳转、409 友好提示、同步全部汇总与页面错误、删除二次确认、auto_sync 关闭与空态、loading 骨架与错误横幅）、`pages/intel/IocTab.source.test.tsx`（2 例：source=feed 参数、来源标签与清除、无 source 不显示）。
- 全量门禁：

| 命令 | 结果 |
| --- | --- |
| `npx tsc --noEmit` | exit 0 |
| `npx vitest run` | exit 0；**63 个测试文件 / 497 个用例全部通过**（无 skip/xfail） |
| `rm -rf dist && npm run build` | exit 0（2675 modules，仅 chunk 体积提示）；`dist/assets/index-Dnmq5ZNP.css 94.78 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-CUAAQQPE.js 1,942.26 kB` |

### 18.3 隔离 release 真实后端浏览器 E2E（`output/capture/t80-tmp/e2e.py`，结果 `e2e-result.json`）
- **环境**：临时目录 `output/capture/t80-tmp/data`、独立 SQLite `ndr.db`；隔离后端 127.0.0.1:8000（uvicorn，直接托管本轮 `src/frontend/dist`，本轮构建 JS `index-CUAAQQPE.js`），env：`NDR_DATA_DIR`、`NDR_DATABASE_URL=sqlite:///.../t80-tmp/data/ndr.db`、`NDR_ENV=production`、`NDR_EDITION=release`、`NDR_DEMO_MODE=false`、`NDR_SEED_DEMO=false`、`NDR_INTEL_FEED_AUTO=0`、`PYTHONDONTWRITEBYTECODE=1`。初始管理员口令由后端生成于隔离目录 `data/initial_admin_password.txt`（不打印、不入报告），隔离库管理员 `must_change_password=0`；临时 viewer `t80_viewer` 仅存在于隔离库，口令运行时随机生成；正式 `data/ndr.db` 与正式 admin 未触碰。因 `NDR_INTEL_FEED_AUTO=0`，页面显示调度关闭提示条（`feeds-auto-sync-off`），后台自动同步未在 E2E 中执行。
- **真实后端验证（非 mock）**：启动后播种 3 个内置源（API id/名称：1 ShadowWhisperer Malware Domains、2 Phishing.Database Active Phishing IPs、3 Emerging Threats Compromised IPs）；页签 URL 同步且 `aria-selected=true`；内置源按 1/2/3 置顶、内置徽标、中文说明、格式/主页/许可证/归属与「内置源不可删除」、无删除按钮；统计总数 3；开关均有 aria-label；1440 无横向溢出/无 console error、无错误边界。真实 PATCH 启停内置源 1 与自动同步内置源 2 返回 200 且状态翻转/恢复；编辑内置源时 URL 与格式禁用，提交 PATCH 载荷仅含运营字段（不含 url/format/kind/builtin_key），间隔 720→「12 小时」，再真实保存恢复 360。真实 POST 新建自定义源（前置前端 URL 校验拦住 `ftp://` 并保留输入）返回 201，自定义源排序/标签/删除按钮正确；真实 PATCH 编辑自定义源名称/间隔/URL 返回 200 并刷新。真实测试与立即同步访问 `https://example.com/t80-ioc-feed.txt`：真实后端出站获取返回 `HTTP 404`、`ok=false`、`error_code=http_status`；页面分别展示「未通过（只读探测，未写入 IOC）」与「立即同步失败」、失败原因与卡内同步失败状态。经 ConfirmDialog 真实 DELETE 返回 204，卡片移除、列表剩 3 个内置源。viewer 独立浏览器会话：只读提示条、无任何 switch/写按钮/删除、保留「查看入库 IOC」、无 console error。点击「查看入库 IOC」真实导航到 `/intel?tab=iocs&source=feed`，显示来源筛选标签「feed（批量订阅入库）」；隔离库尚无真实同步入库的 IOC，列表为空态。
- **受控模拟（Playwright 路由拦截，非后端真实结果，已明确标注）**：成功同步 UI（POST /ioc-sources/{id}/sync 200，解析 3/新增 2/更新 1，展示「立即同步完成，IOC 库已刷新」）；409 `SYNC_IN_PROGRESS`（行内提示「该订阅源正在同步中，请稍后重试。」并恢复按钮）；同步全部（混合结果：成功 1/失败 1，失败原因 `HTTP 404 token=***` 已脱敏，toast/汇总正常）。因 409 模拟响应，Chrome 仅产生 1 条预期资源 console.error `409 (Conflict)`，无 pageerror。
- **矩阵与结果**：4 主题（xuanqing/haoyue/liujin/qinglan）× 3 视口（1366×768/1440×900/1920×1080）= 12 格，全部无横向溢出、无控制台错误、无错误边界、页签激活、3 个内置源卡片可见；`checks_total=45, checks_passed=45`、`matrix.total=12, failed=[]`。减少动效在各页面上下文中设为 `reduceMotion=true`。

### 18.4 本轮截图（`output/capture/t80-*.png`，共 16 张，已用拼图目视抽查）
- `t80-feeds-admin-1440-xuanqing.png`、`t80-feeds-edit-builtin-1440-xuanqing.png`、`t80-feeds-create-custom-1440-xuanqing.png`、`t80-feeds-test-failure-1440-xuanqing.png`、`t80-feeds-sync-failure-1440-xuanqing.png`、`t80-feeds-sync-success-mock-1440-xuanqing.png`、`t80-feeds-sync-409-mock-1440-xuanqing.png`、`t80-feeds-sync-all-mock-1440-xuanqing.png`、`t80-feeds-viewer-readonly-1440-xuanqing.png`、`t80-feeds-ioc-source-filter-1440-xuanqing.png`
- 主题/视口：`t80-feeds-xuanqing-1366.png`、`t80-feeds-xuanqing-1440.png`、`t80-feeds-xuanqing-1920.png`、`t80-feeds-haoyue-1440.png`、`t80-feeds-liujin-1440.png`、`t80-feeds-qinglan-1440.png`

### 18.5 未验证边界与清理
- **未验证边界**：(1) 真实公网同步成功并把 IOC 写入本地库的完整链路未验证——真实出站只验证了 `example.com` 404 失败路径，成功同步与「同步全部」混合结果通过路由拦截按 T79 契约模拟；因此「同步成功后 IOC 库出现新增/停用条目」仅由单元测试（刷新查询/跳转）与真实来源标签/空态验证，未做真实入库后的 IOC 列表核对；(2) 内置源「测试/立即同步」未在 E2E 触发（避免真实拉取大型公网列表）；(3) 后台自动调度同步（`NDR_INTEL_FEED_AUTO` 默认开启）未在 E2E 验证，本轮以 `NDR_INTEL_FEED_AUTO=0` 确定性运行并验证了调度关闭提示；(4) 四主题×三视口矩阵验证布局/激活/无错误，完整交互流程仅在 1440×900 玄青曜黑下执行，其他主题为同页面只读展示；(5) 生产 nginx 托管未验证，本轮由后端同源静态托管最新构建产物；(6) 删除了本次自定义源后隔离库恢复为 3 个内置源，内置源测试与同步未产生数据。
- **清理**：隔离后端后台作业、`output/capture/t80-tmp`（含隔离 SQLite、初始口令文件、临时 viewer、E2E 脚本与结果 JSON）已删除；8000 无监听；`output/capture/t80-*.png` 16 张保留；本轮未改后端/部署/构建脚本，正式 `data/ndr.db` 与 admin 未触碰，无本轮新增 pyc。


---

## 19. T72 最终发布实机 UI 验收（新主机 203.0.113.10，2026-12-16）

### 19.1 环境与脚本
- 目标：`https://203.0.113.10:9443/`（openEuler 24.03 LTS-SP4 x86_64，T72 最终构建 `1.0.0.20261216033959.nogit`，edition=release）；真实后端、真实 HTTPS 与最终发布 `dist`（`index-CUAAQQPE.js` 1,942,256 B、`index-Dnmq5ZNP.css` 94,777 B）。
- 登录账号：临时管理员 `t72_verify`（验收后已删除并清理其 refresh_tokens/ws_tickets/api_tokens，保留审计；`admin` 未改动）。口令仅在运行内存通过环境变量传入，不写脚本/文档/日志。
- 工具：Python playwright + Chromium headless（1920×1080 基准，1366/1440 视口矩阵）；脚本 `t72_ui_full.py` 从 `Temp` 运行后删除；结果 JSON 记录 `checks=38, failed=0, screens=31`；截图输出 `output/capture/t72-*.png`。
### 19.2 覆盖检查（38 项全部通过）
- **登录与实时通道**：登录成功进入控制台，总览顶栏/状态条显示实时通道；`websocket_connected`、`no_reconnect_banner`；无“实时连接已断开，正在重连…”。
- **环境门控**：`/system?tab=settings&category=response`、`category=host` 显示锁定引导（`settings-env-gate-guide-response_live_enabled` / `settings-env-gate-guide-host_ops_enabled`）与说明；受门控项 `setting-row-*` 锁定/不可编辑并显示 `setting-gate-note-*`，锁定项不进入保存草稿；API 直接 `PUT` 开启返回 409 `LIVE_MODE_DISABLED`/`HOST_OPS_DISABLED` 且 details 完整，UI 无未捕获错误。
- **内置特征库升级源 `/detection?tab=upgrade`**：2 条内置源带「内置源」标签、无删除按钮；编辑内置弹窗 `source-builtin-lock-note` 与核心字段禁用（name/url/kind/mirror/auth/proxy）；可修改启用/自动更新/间隔；“测试”对 URLhaus 返回连接正常 toast；点击“立即升级”打开弹窗；ET Open 真实公网升级/回滚在主机完成（见 QA_REPORT §17）。
- **IOC 情报源 `/intel?tab=feeds`**：3 个内置源卡片（1 ShadowWhisperer、2 Phishing.Database、3 Emerging Threats）带内置徽标、无删除按钮并显示内置源不可删除；`feed-enabled-*`/`feed-auto-*` 开关；Emerging Threats“测试”返回解析 200 与 1787 条唯一 IOC；“立即同步”未对大型真实源触发；无控制台错误。
- **release 隐藏演示**：`/system/info` `demo_mode=false`、`demo_features=false`；`/capture` 新建采集任务弹窗 `#ct-mode` 仅 `live`/`replay`，无 `demo` 选项；日志源/沙箱/GeoIP/分布式/大屏无演示入口。
- **系统升级页 `/system/upgrade`**：真实支持状态（`supported=true`，当前版本/构建/edition=release/架构 x86_64、limits 正常）；上传正式 `sulan-ndr-1.0.0-offline-all.zip` 显示文件信息与本地 SHA 计算，期望 SHA 粘贴/匹配后提交按钮可用；SHA 不匹配提示且不可提交；提交触发 428 → 自动申请确认令牌 → 确认弹窗显示文件名/短 SHA/影响说明/令牌剩余有效时间；点击确认后真实升级作业进入进度卡片，状态经历 queued→validating→upgrading→restarting→succeeded；服务重启期间显示重启横幅并自动恢复轮询；成功后显示“升级成功，系统已切换到新版本”并可刷新；详情日志折叠可见；历史记录可查看。不支持状态通过 Playwright 路由拦截模拟（明确标注为模拟）覆盖 `upgrade-unsupported` 与 CLI 指引，不冒充真实证据。
- **AI/2FA/静默时段/语音/探针/大屏/关于**：AI 无远程 provider 时展示降级/本地规则引擎；2FA 页面可进入且 status.available；通知路由静默时段抽屉可打开并保存；本地语音面板音色/语速/音量；分布式探针页部署指南显示 `.zip` 与 `python3 -m zipfile -e`；实时大屏各路由正常；关于页显示 release 正式版与「系统升级」入口。
- **主题与视口矩阵**：4 主题（xuanqing/haoyue/liujin/qinglan）应用并刷新后持久化；1366×768、1440×900、1920×1080 下总览/升级页等无横向溢出、无错误边界；各页面无 console error、无 pageerror。
- **预期错误路径说明**：真实提交升级先返回 428（确认令牌）、重启期间请求短暂失败/断连、409/422 校验拦截属于设计内预期；E2E 仅将未捕获 pageerror 与未预期 console error 计为失败；页面失败文案脱敏（不显示 token/口令/URL userinfo）。
### 19.3 截图（`output/capture/t72-*.png`，UI 31 次截图/30 个唯一文件，另有升级流程 12 张）
截图覆盖：登录/总览实时通道；`/system?tab=settings&category=response|host` 门控锁定与引导；特征库升级内置源列表/内置编辑锁定/测试/升级弹窗；IOC 情报源 3 内置源/测试结果；采集弹窗无 demo；系统升级页支持状态、文件已选、SHA 匹配、确认弹窗、升级进度/重启提示/成功结果/日志详情、不支持模拟；2FA、静默时段、语音、探针部署指南、大屏、关于；4 主题与 3 视口矩阵（1366/1440/1920）。
### 19.4 未验证边界与清理
- **未验证边界**：未在 Firefox/Safari 验证；大文件（GB 级）浏览器上传与 WebCrypto 分片进度仅由单测/组件测试覆盖（真实升级使用 82 MB 离线包）；全页面逐项 CRUD/表单自动化未覆盖；viewer 角色的浏览器视角未在主机单独验证（由组件单测与后端权限测试覆盖）；探针/多节点/断网续传可视化实机未验证；IM/SMTP 通知投递未实机验证；公网安全组未在主机内验证。
- **清理**：临时管理员 `t72_verify` 及 refresh_tokens/ws_tickets/api_tokens 已删除（审计保留）；临时脚本/日志/JSON 与旧试验截图前缀已清理；仅保留最终 `output/capture/t72-*.png`；未修改 `admin` 口令与 `must_change_password=0`。
---

## 20. T4 在线升级前端：Gitee Releases 检查更新、管理员确认与升级进度（2026-12-16）

### 20.1 改动摘要
- **范围**：仅前端（`src/frontend/**`）与本文档；复用既有离线升级页 `/system/upgrade`（`UpgradePage`），在状态区之后新增「在线升级 Gitee Releases」`SectionCard`，原有 ZIP + SHA256 离线上传、作业进度、升级历史与 CLI 指引保持不变；未改后端、部署脚本或 CI。
- **API / 类型**：
  - `src/frontend/src/types/api.ts`：`ConfirmAction` 追加 `'system.online_upgrade'`。
  - `src/frontend/src/types/system.ts`：新增 `OnlineUpgradeSource / OnlineUpgradeSignature / OnlineUpgradeLatestAsset / OnlineUpgradeLatest / OnlineUpgradeLimits / OnlineUpgradeCheckResult / OnlineUpgradeStatus / OnlineUpgradeSubmitResponse`（字段均可选，空值安全）。
  - `src/frontend/src/api/ops/system.ts`：新增 `onlineUpgradeStatus({signal})` → `GET /api/v1/system/upgrade/online/status`、`onlineUpgradeCheck({signal})` → `POST /api/v1/system/upgrade/online/check`、`onlineUpgradeSubmit(confirmToken?, {signal})` → `POST /api/v1/system/upgrade/online/upgrade`（带 `X-Confirm-Token` 当令牌存在）。
- **工具模块 `pages/system/upgradeUtils.ts`**：`ONLINE_UPGRADE_REASON_LABELS`（`not_linux / not_installed / helper_not_installed / helper_inactive / layout_invalid / public_key_unavailable / invalid_url / ssrf_blocked / outbound_blocked / signature_missing / signature_format_invalid / invalid_signature / manifest_invalid / manifest_assets_invalid / manifest_product_mismatch / edition_not_release / arch_unsupported / arch_mismatch / update_source_unreachable / release_api_invalid / release_response_too_large / release_asset_missing / manifest_asset_missing / too_many_redirects / download_timeout / already_latest / version_downgrade / build_downgrade / sha256_mismatch / size_mismatch / asset_too_large / upgrade_in_progress / online_upgrade_in_progress` 等中文标签）、`onlineUpgradeReasonLabel`、`onlineSignatureMeta`（valid→「Ed25519 签名校验通过」/ invalid→失败 cinnabar / unavailable→「签名校验不可用（缺受信公钥）」/ unchecked→「尚未校验」）、`describeOnlineUpgradeError(err, 'check'|'upgrade')` 与 `mapOnlineUpgradeError`（网络、429、5xx、CONFIRMATION_REQUIRED、OFFLINE_UPGRADE_UNSUPPORTED、UPGRADE_IN_PROGRESS（含 active_job_id / online_upgrade_in_progress 区分）、CONFLICT already_latest、SIGNATURE_INVALID、CHECKSUM_MISMATCH、PACKAGE_INVALID / PRODUCT_MISMATCH / ARCH_MISMATCH / EDITION_INVALID / VERSION_TOO_OLD / PAYLOAD_TOO_LARGE / VALIDATION_ERROR 中文可操作文案）。
- **页面 `pages/system/UpgradePage.tsx`**：
  - 查询：`ONLINE_STATUS_QUERY_KEY=['ops','system','upgrade','online','status']`，`useQuery` 调 `onlineUpgradeStatus`（`staleTime 10s`，窗口获焦刷新），「刷新状态」同时刷新离线状态、在线状态、作业与历史。
  - 在线升级区展示：加载骨架（`online-upgrade-loading`，不渲染假数据）→ 状态错误 Banner + 重试（`online-status-error`）→ 不可用卡片（`online-upgrade-unavailable`，原因标签 + 原始 reason 码 + guidance；缺公钥 `public_key_unavailable` 追加 fail-closed 说明）→ 正常内容（`online-upgrade-content`）：当前版本/构建、版本类型/架构、更新源 URL（`online-source-url`）+ repository + 默认源/环境变量覆盖 Tag、上次检查时间、Ed25519 签名校验状态 Tag + 算法 + 是否配置公钥 + 密钥指纹（`online-signature-status` / `online-signature-message`）。
  - 检查结果：`ok=false` 显示 `online-check-failure` Banner（中文原因 + reason 码 + message）并禁用立即升级；未检查（`online-not-checked`）提示先检查；发现新版本（`online-update-available`）显示目标版本/构建/edition、发布标签、发布说明（优先 `latest.release_notes`/`latest.body`，更新源未提供时展示「更新源未提供发布说明（仅提供签名清单与发布资产）。」而非伪造字段），`online-latest-detail` 展示最新版本、版本类型/产品、清单摘要（product/version/build/edition/资产数）、升级包资产（`online-asset-name` 名称/架构/大小/SHA-256）；已最新显示 `online-up-to-date`。检查失败（网络/429/5xx/422 SSRF）显示 `online-check-error` 中文文案 + 重试按钮 `online-check-retry`（失败不改写既有状态）。
  - 管理员操作：`online-upgrade-actions` 内「检查更新」（`online-upgrade-check-btn`，调 `onlineUpgradeCheck`，成功后失效在线状态/离线状态/历史查询）与「立即升级」（`online-upgrade-now-btn`，仅当 available + 有可用更新 + 检查未失败 + 无活跃作业 + 非提交中时可点，否则显示 `online-upgrade-blocked-note` 说明具体原因）。
  - 确认流程：`useConfirmedAction<[], OnlineUpgradeSubmitResponse>({action:'system.online_upgrade', target:'system', purpose:'ui:system.online_upgrade'})`；首次 POST 无令牌被真实后端 428 拦截 → 自动向 `POST /api/v1/system/confirmations` 申请令牌 → ConfirmDialog「确认执行在线自动升级？」（target「版本 X · 构建 Y · tag」、4 条影响说明：实时复查+签名校验+下载、核对清单 SHA-256/大小/版本/构建号/架构/产品名、root 升级助手停服/备份/原子替换/重启/失败回滚、服务短暂中断勿重复提交；令牌剩余秒数/过期重新获取；`online-upgrade-confirm-body`）→ 确认后携带真实令牌重试 → 202 进入既有进度卡；错误经 `mapOnlineUpgradeError` 转为中文显示于 `online-upgrade-error` Banner，`UPGRADE_IN_PROGRESS` 若带 `active_job_id` 则自动接管进度。
  - 进度复用：提交成功 202 `{job_id, origin:'online', ...}` 后设置 `trackedJobId` 并复用既有 `useUpgradeJob` 轮询 `GET /api/v1/system/upgrade/offline/jobs/{job_id}`（活跃 2s、终态停止、服务重启 503/网络失败按 2s→4s→8s→16s→30s 退避并显示重启横幅、约 10 分钟宽限），成功/失败/回滚/日志摘要/历史详情全部沿用既有渲染；作业卡展示在线升级包信息。
  - 权限：viewer 不渲染「检查更新/立即升级/上传」写入口，显示 `online-upgrade-admin-required` 只读 Banner（说明所有写请求仍由服务端按管理员校验并拦截）；仍可查看当前版本、更新源与签名状态。四主题沿用语义 token，`min-w-0` 与换行避免横向溢出。
  - 顶部 PageHeader 描述更新为离线/在线双语。

### 20.2 新增/更新测试与门禁（工作目录 `src/frontend`）
- 更新 `pages/system/UpgradePage.test.tsx`：`vi.mock('@/api/ops/system')` 补齐三个在线 API mock；`beforeEach` 默认返回「无可用更新」在线状态；新增 describe「在线升级（Gitee Releases）」19 例（合计 29 例）：
  1. 管理员检查更新：显示新版本/目标版本/发布标签/发布说明 fallback/签名通过及指纹/资产名/清单摘要，并启用「立即升级」。
  2. 已是最新：显示 `online-up-to-date`，立即升级禁用并给出阻止原因。
  3. `ok=false` 签名无效（`invalid_signature`）：展示检查未通过与中文原因，立即升级禁用。
  4. 检查错误映射：网络失败、429、503、422 `ssrf_blocked`，均显示中文文案与重试按钮。
  5. 428 二次确认：`issueConfirmation` 入参 `action='system.online_upgrade'`、`target='system'`、`purpose='ui:system.online_upgrade'`；首次 `onlineUpgradeSubmit(undefined)`、确认后 `onlineUpgradeSubmit('tok-online')`；弹窗 target 文案含「版本 1.1.0 · 构建 20261216.2 · v1.1.0」；202 后进入既有进度卡并展示成功结果。
  6. 9 种升级错误中文映射：SIGNATURE_INVALID、CHECKSUM_MISMATCH、VERSION_TOO_OLD、ARCH_MISMATCH、UPGRADE_IN_PROGRESS（带 active_job_id 自动接管）、CONFLICT already_latest、429、503、VALIDATION_ERROR（ssrf_blocked）。
  7. 重启恢复：作业轮询先 503 触发重启横幅，约 2 秒退避后恢复成功、横幅消失且轮询 ≥2 次。
  8. 不可用缺公钥 fail-closed：`available=false reason=public_key_unavailable` 显示缺公钥/fail-closed 说明，空值字段安全显示「—」。
  9. 加载态骨架不闪假数据；在线状态接口失败显示错误与重试。
  10. viewer 只读：显示「仅管理员」只读 Banner，无在线操作按钮，不调用任何在线写 API。
- 门禁结果（本机 `pnpm` 不在 PATH，等价使用 `node node_modules\<tool>\...`）：

| 命令 | 结果 |
| --- | --- |
| `node node_modules\typescript\bin\tsc --noEmit` | exit 0 |
| `node node_modules\vitest\vitest.mjs run src/pages/system/UpgradePage.test.tsx` | exit 0；29 passed |
| `node node_modules\vitest\vitest.mjs run` | exit 0；**63 个测试文件 / 516 个用例全部通过**（20.66s） |
| `node node_modules\vite\bin\vite.js build` | exit 0（10.35s，仅 chunk 体积提示）；`dist/assets/index-Dnmq5ZNP.css 94.78 kB`、`query-BpV0BKXD.js 93.96 kB`、`react-B-YUM0Wi.js 208.65 kB`、`echarts-BzuAhy5J.js 770.32 kB`、`index-xG3Jliex.js 1,961.90 kB` |

### 20.3 隔离 release 真实后端浏览器 E2E（临时脚本 `output/capture/topen-tmp/e2e.py`，运行后已删除）
- **环境**：临时目录 `output/capture/topen-tmp/data`、独立 SQLite、`NDR_ENV=production`、`NDR_EDITION=release`、`NDR_SEED_DEMO=false`、`NDR_DEMO_MODE=false`、随机端口、随机隔离管理员口令（仅内存，不写入日志/文档）、隔离库管理员 `must_change_password=0`；隔离后端托管本轮 `src/frontend/dist`（`index-xG3Jliex.js`/`index-Dnmq5ZNP.css`）；Playwright + Chromium 1223；隔离用户 `viewer_e2e`（viewer）经真实后端创建；正式 `data/ndr.db` 与正式 admin 未触碰。
- **真实后端验证（非模拟）**：
  - admin `GET /api/v1/system/upgrade/online/status` 200：`available=false`、`reason=not_linux`、`signature.status=unavailable`、`source.url=https://gitee.com/api/v5/repos/mq5ip/sulan-ndr/releases/latest`、`source.default=true`、`source.repository=mq5ip/sulan-ndr`、`update_available=false`（Windows 开发机预期形态）。
  - viewer `GET status` 200；viewer `POST /online/check` 403 `FORBIDDEN`、`POST /online/upgrade` 403 `FORBIDDEN`（服务端权限拦截）。
  - admin `POST /online/upgrade` 无令牌 → 428 `CONFIRMATION_REQUIRED`（`reason=missing`）；`POST /api/v1/system/confirmations` → 201 `action=system.online_upgrade`、`target=system`、`purpose=ui:system.online_upgrade`、`expires_in_seconds=120`；带真实令牌 `POST /online/upgrade` → 409 `OFFLINE_UPGRADE_UNSUPPORTED`（`reason=not_linux`）；复用同一令牌 → 428（`reason=used`），验证一次性消费。
  - 真实 UI 状态（截图 `topen-online-real-status-1440.png`）：`online-upgrade-unavailable` 显示「在线升级当前不可用…not_linux」、更新源 URL 正常、「立即升级」禁用、离线不支持 CLI 区块可见。
- **Playwright 路由拦截模拟（非真实证据，明确标注「模拟」）**：仅模拟 `GET /online/status`、`POST /online/check`、带令牌的 `POST /online/upgrade` 202 与 `GET /offline/jobs/{id}` 轮询；**不带令牌的首次升级请求放行真实后端返回 428**，UI 自动发起的 `POST /api/v1/system/confirmations` 走真实后端并签发真实令牌（记录 `issued_action/target/purpose` 一致），确认弹窗点击后请求头 `X-Confirm-Token` 与真实签发令牌逐字节相等（`token_matched_real_issued=true`）。
  - 检查更新：点击后展示「发现新版本 v1.1.0」「目标版本：1.1.0 · 构建 20261216.2 · 版本类型：正式版（release）」「发布标签：v1.1.0」、发布说明 fallback 文案、签名「Ed25519 签名校验通过」+ 指纹、资产 `sulan-ndr-1.1.0-linux-x86_64.zip`、清单摘要 `product=Sulan NDR · version=1.1.0 · build=20261216.2 · edition=release`。
  - 确认与进度：确认弹窗「确认执行在线自动升级？」展示完整影响说明与「确认令牌有效，剩余 120 秒」；确认后 202 → 作业轮询 5 次（1 次 queued → 2 次 503 触发重启横幅「服务正在重启，等待恢复后继续…」「第 1 次」「下次等待 2 秒」「约 10 分钟」→ 1 次 upgrading → 1 次 succeeded），成功结果 `upgrade-result-succeeded` 出现且重启横幅消失。
  - 错误态：`ok=false` 签名无效（`invalid_signature`）显示「更新检查未通过…invalid_signature…」且立即升级禁用；网络 `route.abort` 显示「无法连接后端服务，请检查网络或服务状态后重试」，点击「重试检查」后恢复成功。
  - viewer 视角（1366，模拟 available+有更新+离线 supported）：`online-upgrade-admin-required` 可见且含「仅管理员」，`online-upgrade-actions/check/now` 计数 0，离线 `upgrade-admin-required` 可见且上传表单计数 0；除 `/api/v1/auth/*`（login/ws-ticket 正常 POST）外无写请求（`write_requests_from_viewer_page=[]`，共 36 个请求），viewer console error 为空。
- **矩阵**：4 主题（xuanqing / haoyue / liujin / qinglan）× 3 视口（1366×768 / 1440×900 / 1920×1080）共 12 组，`docScrollWidth==clientWidth`、`offenders=[]`，无横向溢出。
- **错误白名单**：`page_errors=[]`；`console_errors_all` 仅 4 条预期资源失败（428×1、503×2、`net::ERR_FAILED`×1），`console_errors_unexpected=[]`。
- **结果**：`ok=true`，真实后端检查、模拟分支、矩阵、viewer 全部通过。

### 20.4 本轮截图（`output/capture/topen-*.png`，共 19 张，已目视复核关键 4 张）
- 状态与流程：`topen-online-real-status-1440.png`、`topen-online-check-update-1440.png`、`topen-online-confirm-1440.png`、`topen-online-restarting-1440.png`、`topen-online-succeeded-1440.png`、`topen-online-error-signature-1440.png`、`topen-online-viewer-1366.png`
- 四主题 × 三视口矩阵（12 张）：`topen-online-matrix-{xuanqing,haoyue,liujin,qinglan}-{1366,1440,1920}.png`

### 20.5 未验证边界与清理
- **未验证边界**：(1) 真实 Linux 主机 + root 升级助手执行在线升级（Gitee Releases 实时检查、下载真实资产、验签、原子替换、重启恢复）未在 Windows 开发机实机执行；本轮真实后端只验证 release 形态下的 status/权限/确认令牌签发与消费、409 not_linux 拒绝，检查/升级/作业响应按 T2 契约通过 Playwright 路由拦截**模拟**（确认令牌与 428 走真实后端），真实公网 Gitee Releases 检查未从 UI 触发；(2) viewer 写权限拦截由真实后端 403 + 浏览器只读视角双覆盖，但真实 Linux supported 形态下的 viewer 点击未实机验证（前端已不渲染写按钮）；(3) 升级作业重启恢复的浏览器 503 为路由模拟，真实服务重启窗口仅由单测/E2E 轮询逻辑与既有 t76/T72 离线升级实机证据覆盖；(4) 未重新打包发布包（由后续发布任务执行）。
- **清理**：临时目录 `output/capture/topen-tmp`（含隔离 SQLite、脚本、日志）、隔离后端进程与临时 listener 已清理；仅保留 `output/capture/topen-*.png` 19 张；未改后端/部署/CI，正式 `data/` 与正式 admin 未触碰。
## 21. 态势大屏动态效果与缩放/平移详细查看（T81 / t4，2026-12-17）

### 21.1 改动摘要
- **范围**：仅 `src/frontend/src/pages/screen/**`、`src/frontend/src/charts/**` 与本文档；未改 API、后端、部署与仪表盘页面。
- **共享交互原语**：新增 `pages/screen/useZoomPan.ts`，以 `{k,tx,ty}` 单一状态表达视口；提供 `zoomAt/panViewport/normalizeViewport/focusOn/reset/onKeyDown` 与 Pointer Events（拖拽、双指捏合、双击）、原生 non-passive wheel、按钮工具条；手势忽略 `button/a/input/select/textarea/[data-zoom-pan-ignore]`，滚轮另忽略 `[data-zoom-pan-wheel-ignore]`；页面隐藏时释放手势。边界约束保证放大后内容覆盖视口、小于视口的方向居中。
- **工具条**：`components/ViewportControls.tsx` 统一渲染「− / 百分比 / ＋ / 复位」，`data-testid=<prefix>-zoom-{out,percent,in,reset}`；`aria-live` 可关闭，双击与指针事件不冒泡到画布；`DetailViewIcon` 用于详细查看入口。
- **四页接入**：总览、拓扑、地理、攻击链均保留原有顶部 `ScreenWindowSwitch` 实时窗口与布局栅格。拓扑 `onChartReady` 暴露 ECharts 实例并保存 zoom/center，刷新只更新 option 不重置视口；地理与攻击链在固定 `viewBox` 画布内用 `<g transform>` 缩放平移，`vector-effect=non-scaling-stroke` 保证线宽不随缩放变粗；交互元素与画布手势互斥。
- **详细查看**：总览的「流量趋势」「告警/事件趋势」新增「详细」按钮（`overview-traffic-detail-open` / `overview-trend-detail-open`），打开 `ScreenDetailDialog` 浮层复用同一 option 以 520px 高度重绘；支持 Escape、遮罩点击、关闭按钮，打开时聚焦面板、关闭后恢复原焦点，testid 为 `*-detail` / `*-detail-panel` / `*-detail-close`。
- **动态效果**：总览扫描束（`tj-scan-overlay__beam`，7.5s）、拓扑扫描束、地理 ping/弧线、攻击链连线虚线流动（`tj-ac-edge--flow`，1.1s）、KPI 实时脉冲；统一由 CSS `@media (prefers-reduced-motion: reduce)` 与 `html[data-reduce-motion='true']` 关闭或减弱，ECharts 由 `chartAnimation()` 读取同一开关；`reduced-motion` 只去过渡动画，不关闭缩放/平移/滚轮/键盘操作。
- **性能约束**：动画只走 transform/opacity/stroke-dashoffset，不触发布局；SVG 使用 `<g transform>` 而非重排节点；攻击链弧线维持既有上限，未引入重型图形库；页面隐藏时清理手势与动画状态。

### 21.2 测试与门禁（工作目录 `src/frontend`）
- 新增 `useZoomPan.test.tsx`：9 例，覆盖 clamp/归一化锚点缩放、边界夹取、滚轮系数、按钮放大/缩小/复位、`reset` 不触发 `onInteract`、键盘 `+/0/Escape/ArrowLeft`、指针阈值与拖拽平移、交互元素忽略、双击放大。
- 新增 `components/ViewportControls.test.tsx`：3 例，覆盖比例播报、按钮派发、边界禁用、`aria-live` 开关与双击不冒泡。
- 新增 `components/ScreenDetailDialog.test.tsx`：3 例，覆盖关闭不渲染、dialog 语义、关闭按钮/Escape/遮罩与面板内点击隔离。
- 新增 `charts/theme.test.ts`：3 例，覆盖 `chartAnimation` 默认开启、系统 `prefers-reduced-motion` 关闭、应用级 `data-reduce-motion` 优先与 `enable=false` 常关。
- 更新 `charts/EChart.test.tsx`：新增 `onChartReady` 暴露实例与卸载回收 `null` 的生命周期用例（该套件 5 例）。
- 更新 `charts/EChart.tsx`：`onChartReady?(instance | null)` 回调，供拓扑保存/复位 ECharts 漫游状态；不影响既有 empty/loading 覆盖层与主题切换语义。
- 新增 `geoState.ts` / `geoState.test.ts`：地理视图有数据集 / 无流量 / 仅内网三种降级状态纯函数，5 例。

| 命令 | 结果 |
| --- | --- |
| `npm --prefix src/frontend run typecheck` | exit 0（`tsc --noEmit`，无输出） |
| `npm --prefix src/frontend test -- src/pages/screen src/charts` | exit 0；14 个测试文件 / 85 个用例全部通过（React Router Future Flag Warning 为既有 stderr） |

### 21.3 四主题 / 布局 / 实时窗口回归复核
- 新增样式全部使用 `--tj-*` 语义 token 与 `color-mix`，无硬编码主题色；`tj-viewport-shell` 仅加 `touch-action:none` 与 focus ring，未改三栏 grid、`ScreenPanel` 头部/主体结构与响应式断点。
- 实时窗口链路未改：`useScreenWindow`、query key、`ScreenWindowSwitch` 与刷新按钮保持原语义；既有 `realtime.test.ts` 21 例、`useScreenWindow.test.tsx` 4 例、`ScreenRealtimeUi.test.tsx` 9 例均通过。
- `reduced-motion` 下动效关闭但工具条、滚轮、键盘、拖拽仍可用；`chartAnimation` 单测与应用级标记单测已覆盖。

### 21.4 未验证边界
- 本轮未执行浏览器实测：工作区没有运行中的 NDR 前后端服务，调试浏览器禁止导航 DSH 自身 origin；四主题 × 视口矩阵、真实滚轮/触摸跟手与刷新后缩放保持需在集成环境由人工或 E2E 任务补验。本轮证据为单测 85/85 + typecheck + 静态 token/布局复核，未把静态证据冒充实机证据。
- 既有的 `ScreenRealtimeStatusBar` 慢查询 3s 轮询性能问题属 T1 报告中的后端/缓存范围，不在本任务 in-scope 内，未作改动。

---

## 22. 态势大屏响应式重排与国家名中文映射（2026-12-17）

### 22.1 响应式断点与布局契约
 - `ScreenLayout` 移除固定 `SCREEN_WIDTH=1920` / `SCREEN_HEIGHT=1080` 缩放画布与 `transform: scale()`，改为 `100vw × 100dvh` 弹性视口；`data-testid="screen-layout"`、头部/导航/轮播/四角/主题行为保持不变。
 - 四个大屏页面在 `xl`（≥1280px）恢复 12 栅格（总览 3/5/4、地理 9/3、拓扑 9/3、攻击链 3/6/3）；窄于 `xl` 时改为单列（攻击链 `md` 起两列），`.tj-screen-grid` 采用 `grid-auto-rows: minmax(260px, auto)` + 内部纵向滚动，避免横向滚动。
 - 字号 `text-screen-*` 改为 `calc(clamp(min, vw, max) * var(--tj-font-scale, 1))`，1920px 处回落原字号；页眉/页脚内边距与标题框高度使用 `clamp()` / `vh`，顶部间距随视口收缩。
 - `<=1500px` 隐藏品牌副标题；`<=1180px` 隐藏导航序号、时钟与语音播报文字；`<=900px` 页眉换行、导航整行、隐藏告警计数与底部同步信息；`<=640px` 进一步压缩品牌/导航与底部元信息并隐藏全屏按钮；`<=700px` 高度档位压缩页眉/页脚/内容内边距。
 - `EChart` 保持 `width:100% / height:100%` 与 `ResizeObserver` 自适配；`ScreenChart` 的 `height` 支持数字或 CSS 长度（大屏环形图用 `clamp(180px, 22vh, 238px)`）；攻击链 SVG 显式 `viewBox`（取 `useZoomPan` 实测像素尺寸）+`preserveAspectRatio="xMidYMid meet"`，保证 T81 缩放/平移/复位/键盘/滚轮手势坐标不变，数据刷新不重置视口。

### 22.2 国家名中文映射验证
 - 新增 `src/frontend/src/pages/screen/countryZh.ts`：`countryNameZh(code?)` 对 ISO 3166-1 alpha-2 代码（大小写/空白不敏感）返回简体中文名，249 个官方代码全覆盖；未知、空值与占位码 `XX` 返回 `null`，无新依赖。
 - `GeoPage` 的 `selectedLocationText`、`countryLabels`、国家明细与选中点徽标优先使用 `countryNameZh(country_code)`，无映射回退 GeoIP `country_name` 或原代码；城市始终保留 GeoIP 原文（例如 `中国 · Beijing`、`美国 · New York`），不翻译城市。
 - 新增 `GeoPage.test.ts` 5 例：CN/US/DE/HK/TW 映射与大小写空白、未知/空值回退、展示层优先级、城市原文保留、内部点与 GeoIP 未命中语义；无 skip/xfail。

### 22.3 本轮自动化证据
| 命令 | 结果 |
| --- | --- |
| `npm --prefix src/frontend run typecheck` | exit 0（无输出） |
| `npm --prefix src/frontend test -- src/pages/screen src/charts` | exit 0；15 个测试文件 / 90 个用例全部通过（React Router Future Flag Warning 为既有 stderr） |
| `npm --prefix src/frontend run build` | exit 0；2683 modules，8.49s，仅有既有主包 >1500 kB 体积提示 |

### 22.4 未验证边界
 - 本轮未启动前后端服务，也未做浏览器视口矩阵实测；响应式断点与窄屏/矮屏无溢出结论来自 CSS/网格静态复核与单测，不冒充实机证据；四主题 × 多分辨率截图、真实滚轮/触摸跟手仍需在集成环境人工补验。
 - `PlaceholderScreen` 已无路由引用，仅同步了过时画布文案；未改变其结构。

## 23. 2026-12-17 访问关系图、网段资产与渲染防御加固

### 23.1 访问关系图（TopologyPage）
- 移除 ECharts graph，改为自定义三栏分层 SVG（外部端点→内部资产→采集探针）：跨栏贝塞尔箭头、同栏绕行、可点击/键盘聚焦连线与按钮节点；节点按风险着色；线宽随流量、涉警发光+流光；每栏默认折叠（6/6/4）并可展开，选中被折叠节点自动展开。
- 保留时间窗/含探针/网段防抖筛选/暂停/全屏/右侧详情/风险节点/Top 流量；增加 fit/滚轮指针锚缩放/拖拽平移/键盘缩放复位方向键；scope 变化才复位，realtime 刷新保持视角；空态/加载/错误/截断/降级语义与 data-testid 保留。
- 新增 `TopologyPage.test.tsx`(13)、`topologyLayout.test.ts`(16)、`topologyView.test.ts`(13)；`npm --prefix src/frontend test -- src/pages/screen` 18 files/131 tests，全量 89 files/708 tests（子代理实跑）。
- 未验证：真实浏览器四主题/响应式/全屏/真实数据+WS 联调、双指捏合/pointer capture/wheel deltaMode/reduced-motion/80 节点性能均未测。

### 23.2 按网段批量添加资产
- 新增资产弹窗支持按 CIDR 批量添加，预览主机数、跳过已存在 IP、单次最多 1024 个主机地址、结果展示创建/跳过/截断；后端 `POST /assets/batch-subnet` 原子提交并写审计。
- 后端 `tests/assets/test_assets_subnet_batch.py`、前端 `assets/{subnet.test.ts,AssetFormModal.subnet.test.tsx,api/ops/assets.test.ts}` 覆盖；未做真实浏览器交互与超大网段性能实测。

### 23.3 渲染错误防御加固
- API 层新增 `api/normalize.ts` 对分页/告警/事件/资产/大屏响应做确定性数组/对象归一，图表与 DataTable 增加防御性读取；新增 `normalize.test.ts`、`arrayProps.test.tsx`、`theme.test.ts`、`DataTable.test.tsx`、`ops/assets.test.ts` 等。
- 未验证边界：线上偶发 `Cannot read properties of undefined (reading 'length')` 无法唯一复现；本轮为响应归一 + 组件兜底 + 单测加固，不声称锁定单一根因，未做真实浏览器复现。

## 24. 2026-12-17 大屏滚轮缩放、新版本提示与地理威胁弧线（m10919）

### 24.1 新版本及时提示
- 新增 `hooks/useUpdateNotice.ts`：查询 `GET /system/upgrade/online/status`（`staleTime=60s`、`refetchInterval=5min`、窗口聚焦刷新），仅当 `update_available===true` 且存在 `latest.version` 时视为可用；发布说明优先 `release_notes` 否则 `body`；关闭状态存 `localStorage` 键 `sulan-ndr.update-notice.dismissed`（读写均 try/catch），版本再次更新时重新提示。
- 控制台 `AppLayout` 顶部新增 `UpdateNoticeBanner`（`data-testid=update-notice-banner`，role=status）：「发现新版本 vX (build)」+「查看新版本」Link 到 `/system/upgrade` + 立即重新检查 + 关闭；态势大屏顶栏新增 `UpdateNoticeChip`（`data-testid=update-notice-chip`）角标；仅提示，不自动下载或安装。

### 24.2 大屏滚轮缩放
- `ScreenLayout` 导出 `SCREEN_ZOOM_MIN=1 / SCREEN_ZOOM_MAX=2.2 / SCREEN_ZOOM_STEP=0.1` 与 `clampScreenZoom`；在内容区原生 `wheel` 监听（`passive:false`）：跳过已 `defaultPrevented`、`ctrlKey`（保留浏览器缩放）及 `[data-zoom-pan-ignore]` / `[data-zoom-pan-wheel-ignore]` 子树；以指针位置为 `transformOrigin` 缩放；路由切换复位为 100%；页脚新增缩放指示/复位按钮（`data-testid=screen-zoom-indicator`，「缩放 N%」，点击复位）。
- 内容区新增 `data-zoom-level`，内容容器 `data-testid=screen-zoom-content`；保留自适应重排与既有缩放/平移组件。

### 24.3 地理态势威胁弧线优先与图例
- 后端 `/dashboards/geo` 弧线新增 `threat_level/alert_count/attack_types/alert_only`；威胁等级由正反向告警对与端点告警严重级推导，仅告警无 Flow 的公网对生成 `bytes=0/flows=0` 的 `alert_only` 弧线；排序按 威胁等级 → 严重级 → bytes → flows，截取 `MAX_GEO_ARCS`。
- 前端 `pages/screen/geoArcs.ts` 提供 `sortArcsByThreat/arcTone/arcThreatRank/arcSeverityRank/arcThreatColor`（恶意红/可疑金/正常青）；`GeoPage` 仅取前 28 条、轮播焦点优先威胁弧线、正常弧线加低透明度虚线背景样式 `tj-geo-arc--background`，图例拆为 `geo-legend-threat-arc` / `geo-legend-normal-arc`，焦点卡片显示「实时威胁流/实时流量」、威胁标签、告警数与攻击类型。

### 24.4 自动化证据与未验证边界
- 测试：`geoArcs.test.ts`(3)、`useUpdateNotice.test.ts`(3)、`GeoPage.test.ts`(5)、后端 `tests/soc/test_dashboards.py` 新增威胁优先/仅告警弧线用例、`tests/core/test_perf_improvements.py`。typecheck 与定向单测通过（见最终汇总）。
- 未验证边界：未启动运行中的 NDR 服务做真实浏览器 E2E；滚轮在触控板/不同浏览器 `deltaMode`、缩放后与内部平移手势叠加、四主题多分辨率视觉、后端调度器真实周期触发与更新提示端到端需在集成环境人工/Playwright 补验。

## 25. 2026-12-17 访问关系图分区重设计（m11325）

### 25.1 三区强分区与跨区通道
- `topology/topologyLayout.ts`：泳道增加 `zoneCode`（EXTERNAL/INTERNAL/PROBE）与每栏统计 `relationCount/alertEdgeCount/totalBytes/totalFlows`；新增 `LayoutChannel`/`LayoutChannelFlow` 汇总外↔内、内↔探针之间的双向访问（count/bytes/alerts）；连线携带 `relation`（外→内/内→外/内→内/外→外/探针观测）与源/目锚点坐标；布局宽度 1104、三栏宽 292、栏间距 96（跨区通道带）。
- `topology/TopologyGraph.tsx`：分区背景（外部端点地球环纹、内部资产网格、采集探针同心圆+雷达扫掠）、四角装饰与栏头统计/涉警徽标；每区独立裁剪路径；跨区通道竖向虚线轨道与流量标签（外→内 N / 内→外 N / 探针→内 N 等，涉警高亮）；关系类配色、选中/悬停光圈、涉警流光、非涉警关系流线、节点聚焦时前 6 条关联边提示标签；原有选中/下钻/缩放/平移/暂停/时间窗/data-testid 契约保持不变。
- `topology/topology.css`：使用主题 token 新增分区/通道/关系边样式，保留 reduced-motion 双开关关闭全部新动画。

### 25.2 访问关系类型筛选
- `TopologyPage` 新增 `topology-relation-filter` chips：全部 + 外→内 / 内→外 / 内→内 / 外→外 / 探针观测，显示各类连线数量，按源/目的分区归类的确定性纯函数 `relationKeyOfLanes`；筛选同时裁剪节点集合并清空选中；无匹配时在 chips 下给出空态并可一键清空（chips 保持可见可切回「全部」）；右侧风险节点/Top 流量与图例统计同步过滤结果。

### 25.3 验证与未验证边界
- 自动化：`npm --prefix src/frontend run typecheck` exit 0；拓扑定向 `src/pages/screen/TopologyPage.test.tsx`、`topology/*` 3 文件 43 用例通过；全量前端与 build 见最终汇总。
- 视觉自查：临时预览入口（已删除）用固定夹具渲染 `TopologyPage`，Headless Edge 1440×900 截图存 `output/capture/topology-redesign-1440.png`，确认三栏分区、通道标签、涉警流光与右侧面板布局无重叠/截断。
- 未验证边界：未启动真实 NDR 服务与真实采集数据联调；四主题完整矩阵、窄屏/大屏实机、真实浏览器动画帧率、双指捏合/80 节点性能未实测；上述范围仍需集成环境补验。

## 26. 2026-12-17 控制台滚动、审计分页、Geo 性能与采集稳定性（m11660/m11665/m11670）
### 26.1 控制台滚动与审计日志分页
- `.tj-scroll` 的 `overscroll-behavior` 由 `contain` 改为 `auto`，解除 DataTable 无固定高度滚动容器对鼠标滚轮的阻断；事件工作台/告警中心/资产中心/威胁情报等表单页恢复页面级滚动。模态与抽屉的独立滚动边界需在集成环境人工复核。
- 审计日志保留服务端分页（page/page_size/sort 经 URL 同步），搜索防抖 350ms；修复 `DataTable` 切换每页条数时与父级重置页码同时更新导致分页参数丢失的竞态。新增 `AuditPage.test.tsx` 3 例（首请求参数/下一页/切换每页条数）。
### 26.2 地理态势与 GeoIP
- `/dashboards/geo` 流量与告警改为 SQL 聚合；GeoIP 二进制/文本解析改 `inet_pton`，启动预热并建立前缀哈希最长匹配索引、用廉价指纹替代全表哈希。
- `geoip_countries.json` 补全 75 条缺失经纬度；数据库记录缺坐标时以国家中心点兜底，避免点被地图丢弃。
### 26.3 采集与检测稳定性（真实环境 1.0.9 联调）
- 真实主机采集口链路正常（enp2s0f1 UP/1000M），但 SQLite `database is locked` 导致 analytics 检测器与审计写入失败，并因 `PendingRollbackError` 使 live capture runner 崩溃退出、健康变为 `no_live_task`。
- 已修复：analytics 每检测器短事务 + lock 重试、audit 失败不使运行失败；capture live flush 每 chunk 重试 4 次，`_process_task` 保存点隔离锁错误与非锁错误；新增 `tests/domains/test_analytics_lock_retry.py`。
### 26.4 验证与未验证边界
- 自动化：后端 analytics/capture 318 passed，GeoIP/dashboards 51 passed，审计分页 11 passed，新增锁重试 3 passed；前端 typecheck exit 0，全量 93 files / 719 tests passed，build exit 0（2693 modules）。
- 未验证边界：尚未在真实浏览器中实测各表单页滚轮与四主题矩阵；Geo 慢查询优化与采集恢复需部署新版本到运行中的测试主机后再做端到端复核。

---

## 27. 2026-12-18 访问关系图可读性重设计（v1.0.11 / t1）

### 27.1 范围与契约
- 本轮只修改访问关系图：`pages/screen/TopologyPage.tsx`、`TopologyPage.test.tsx`、`pages/screen/topology/` 的 `topologyInsights.ts` / `topologyInsights.test.ts` / `topologyLayout.ts` / `TopologyGraph.tsx` / `topology.css`，以及本节追加；未改版本号、其它页面、共享 `ScreenUI/ScreenLayout/screen.css`，未提交或发布。
- 三栏分层 SVG、箭头方向/线宽/涉警流光、实时/暂停/时间窗/含探针/缩放/平移/复位/双击下钻、四主题、加载/错误/空态全部保留。既有 `data-testid` 不删不改；搜索框 `aria-label="按网段或 IP 过滤拓扑"` 保持，placeholder 扩为“搜索 IP / 资产 / 探针 / 网段”。新增 `topology-search-note`、`topology-relation-list`、`topology-relation-*`、`topology-probe-summary`、`topology-neighbor-list`、`topology-neighbor-*`、`topology-risk-chips`、`topology-edge-relation`、`topology-edge-probe`、`topology-edge-probe-note` 等增量钩子。
- `TopologyPage.test.tsx` 仍覆盖既有网段过滤/实时/时间窗/含探针/缩放/风险/空态契约，并新增 3 个 DOM 交互用例（14 → 17）；`topologyInsights.test.ts` 新增 12 个纯函数用例，`topologyLayout.test.ts`(16)、`topologyView.test.ts`(13) 保持通过。

### 27.2 默认可读性与交互重设计
- 节点卡片主行显示资产名（回退 IP），副行显示“内网 / 外网 / 探针”分区徽标 + IP · hostname（无 hostname 回退设备类型）；节点 aria-label、键盘操作、tooltip 保留并补充分区。`CARD_HEIGHT` 56→60、`ROW_GAP` 12→14，给两行身份信息留空间。
- 未选中时右栏不再只是空态：`relationIndex` 按“涉警数↓ → 字节↓ → key”排序汇总当前范围关系，默认最多 60 条；每行直接显示“谁 → 谁”、关系类型、字节、会话、涉警、探针归属/未归属，整行可点选进入关系详情。面板顶部另给出 `probeAttributionSummary`（可直接归属 N 条 / 未提供归属 M 条 / 可确认探针）。
- 选中节点时显示 `neighborsOfNode` 的全部关联访问：方向徽标（访问/被访问，按真实边方向而非对端位置）、对端资产名与 IP、关系类型、流量/会话/涉警、探针归属；点行进入关系详情，点右侧独立箭头切换到对端节点。自动包含当前布局折叠隐藏的对端，列表项高亮当前关系；不回改被选边。
- 选中关系时详情新增“关系类型”（含中文说明）与“探针归属”字段；未归属时明确显示“未提供探针归属”及原因说明，不显示伪造探针。
- 搜索抽为纯函数 `searchTopology`：空查询不过滤；多词 AND，匹配 IP、资产名、hostname、device_type、节点 ID、分区/类型中英文关键词。普通词走焦点模式（命中节点 + 1 跳直接关联节点 + 任一端命中的关系）；仅单个完整/点分 IPv4 前缀且无节点完整匹配时沿用严格网段过滤（仅两端均在范围内的关系）。顶部 note 给出命中/带出节点数和关系数，并提供“清空搜索”；无结果空态与“清空过滤”保留。
- 右侧风险节点改为可换行的紧凑 chips（IP/资产名 + 告警数，选中高亮），Top 流量面板保留原结构；新增样式只引用 `--tj-*` 主题 token，六类关系色与原主题兼容。

### 27.3 探针归属边界（不编造）
- 现有 `/dashboards/topology` 后端按 `src_ip/dst_ip/protocol/app_protocol/direction` 聚合，返回的边只有 `source/target/bytes/packets/flows/protocol/app_protocol/alert_count/direction/severity`，没有“实际采集探针/上报探针”字段（`src/backend/app/domains/dashboards/service.py:1053-1313`）。本轮按范围不改后端。
- 因此 `edgeProbeAttribution` 只对端点 `kind === "probe"` 的关系给出可确认归属（来源/目的探针，双探针显示两端，自环只记一次）；缺端点或普通资产间关系一律为“未提供探针归属”，不按图中探针名字猜测。清单行、关系详情与探针概要都标明这一语义。若要逐条流真实显示上报探针，需后端在拓扑边补充探针标识后由前端接入。

### 27.4 响应式修复
- `<1280px` 的共享 `.tj-screen-grid` 原会把拓扑单列行压成较矮的固定行轨，导致图谱压住右栏/下方 inspector。现仅给拓扑页增加作用域类 `.tj-topology-page` / `.tj-topology-grid`：单列行轨改为 `max-content`、由外层网格统一纵向滚动；`<xl` 图谱最小高 340px（`sm` 起 520px），inspector 不再用 flex 压缩而随关联清单自然展开；`xl` 仍是 12 栅格、图 8/右列 4，保持内部滚动。
- 拓扑页 header 在 `<1280px` 允许换行；`<640px` 隐藏说明副标题、收紧间距和时间窗按钮横向 padding，使搜索在首行、新鲜度一行、时间窗/暂停/全屏同一行，无横向溢出。只影响拓扑页面，未改共享组件。

### 27.5 自动化证据（2026-12-18 最终独立重跑）
| 命令 | 最终实跑结果 |
| --- | --- |
| `npm --prefix src/frontend run typecheck` | exit 0（`tsc --noEmit` 无输出） |
| `npm --prefix src/frontend test -- src/pages/screen/TopologyPage.test.tsx src/pages/screen/topology/topologyLayout.test.ts src/pages/screen/topology/topologyView.test.ts src/pages/screen/topology/topologyInsights.test.ts` | exit 0；4 个文件 / 58 个用例全部通过（TopologyPage 17、insights 12、layout 16、view 13；仅既有 React Router Future Flag 警告在 stderr） |
| `npm --prefix src/frontend test` | **最终 exit 0：102 个文件 / 763 个用例全部通过**（Duration 168.00s，含拓扑 4 个文件；仅既有 React Router Future Flag 警告）。过程记录：首次全量 100 文件 / 757 用例中唯一失败在非 t1 的 `src/api/normalize.test.ts:59`（recent_alerts 被补默认字段）；该文件及实现不在 t1 范围，未由 t1 修改；已通知 `frontend-overview`。其修复 `normalize.ts`（仅收口已存在字段，不补缺失字段）后，本成员独立重跑 `npm --prefix src/frontend test -- src/api/normalize.test.ts` → 1 文件 / 16 用例通过，再独立重跑全量得到上述 exit 0。 |
| `npm --prefix src/frontend run build` | 全量测试结束后单独执行，最终复跑 exit 0；vite 构建成功，`TopologyPage-CT-Yj2Rf.js` 63.86 kB（gzip 20.08 kB），built in 11.11s |

### 27.6 临时夹具预览与截图（非 E2E）
- 只做了页面级视觉自查：临时 Vite 入口 + 固定 11 节点 / 14 关系夹具（mock `dashboardsApi.topology`），外层用“预览外壳占位（非产品顶栏/底栏）”近似真实内容区高度；用 Headless Edge + CDP `Emulation.setDeviceMetricsOverride` 设置真实 CSS 视口，程序化切换主题、选节点/关系、输入搜索后截图。临时入口、驱动与夹具均已删除，不参与产品构建。
- 截图均保留在 `output/capture/`，人工逐张查看：
  - 1440×900：`topology-v111-xuanqing-1440.png`（默认关系清单）、`topology-v111-xuanqing-node-1440.png`（核心数据库节点，6 条关联访问在 DOM 中）、`topology-v111-xuanqing-edge-1440.png`（203.0.113.9 → 核心数据库关系详情）、`topology-v111-xuanqing-search-1440.png`（搜索“核心探针”）、`topology-v111-haoyue-1440.png`（浅色）、`topology-v111-liujin-1440.png`、`topology-v111-qinglan-1440.png`。
  - 宽屏：`topology-v111-xuanqing-1920.png`（1920×1080）、`topology-v111-xuanqing-1280.png`（1280×800）。
  - 单列响应式：`topology-v111-xuanqing-1024.png`（1024×768）、`topology-v111-xuanqing-768.png`（768×1024）、`topology-v111-xuanqing-390.png` 与 `topology-v111-haoyue-390.png`（390×844 深/浅主题）；`topology-v111-xuanqing-node-1024-detail.png`、`topology-v111-xuanqing-node-390-detail.png` 为选中节点后将外层网格滚到 inspector 的截图，可见全部 6 条关联访问及方向/关系/流量/会话/涉警/探针归属。
- CDP 实测量：1440×900 header 52px、grid 706px、inspector 397px；1280×800 grid 620px；1024×768 header 92px、单列行轨 `520px + 1575.38px`、grid 可视 553px / 可滚 2107px、graph bottom 689 < inspector top 701（不再重叠）；768×1024 graph bottom 771 < inspector top 783；390×844 header 由 196px 降到 158px、grid 可视 519px / 可滚 1988px、行轨 `340px + 1636.25px`、graph bottom 615 < inspector top 627。各测量点 `headerOverflow=0`、`gridOverflowX=0`、文档宽等于视口宽。
- 已目视结论：四主题默认态、节点详情、关系详情、搜索聚焦均无重叠/明显错位，浅色与深色主题的前景/关系色/探针金标可读；1440 右栏清单需在面板内滚动阅读更多（DOM 全量）；1024 图占满首屏后，外层纵向滚动可看到 inspector 且全部 6 条关联访问清晰可点。

### 27.7 未验证边界
- 未启动真实 NDR 前后端服务，未用真实采集数据、真实 WebSocket 推送或真实认证会话验证；截图是 mock 夹具的静态页面级预览，不构成 E2E/实机联调。实时刷新、暂停计时、时间窗切换、含探针开关、全屏、真实登录/主题切换的实际交互仍须在集成环境补验。
- 仅用程序化 `.click()` / 原生 input value setter 触发选中与搜索；未做真实鼠标滚轮/拖拽/双标捏合/触摸、键盘 Tab 全链路、reduced-motion 与 80 节点真实数据性能的浏览器验证。
- 390px 窄屏下分层图会按宽度自动缩到约 0.33 倍，节点文字过小，只适合当总览；实际窄屏操作应使用其下方可读的访问关系清单（无横向溢出）。极端小屏/旧 WebView/真实大屏拼接与外部产品顶/底栏叠加未测。
- 全量 vitest 首次曾因非 t1 的 `src/api/normalize.test.ts:59` 并发回归失败；`frontend-overview` 修复后已由本成员独立重跑该文件（16/16）与全量（102 文件 / 763 用例全通过）。未修改其它页面/API 实现来掩盖失败。

---

## 28. 2026-12-18 态势总览“页面运行出错”根因修复与前端首屏优化（v1.0.11 / t2）

### 28.1 根因与复现边界
- “页面运行出错”来自 `pages/errors/RouteErrorPage.tsx:12`（路由级 `errorElement`）；`/screen/overview` 使用没有本地错误边界的 `ScreenLayout`，总览渲染异常会冒泡到该页并显示 `error.message`。本轮没有拿到线上 1.0.9 主机该次错误的 message/堆栈或原始 overview/traffic 响应，也没有可复现的真实会话，因此不能把线上具体报错文案逐字归因。用与后端 `dashboards/service.py` 一致的规范响应在 jsdom 中渲染正常，未把规范数据误判为根因。
- 数据形状审查确认两个可实际复现的崩溃面：① API 归一化此前只保证外层容器是数组/对象，数组元素内的 `severity/status/title/alert_type/...` 仍可能是数字、对象或 null，`normalizeSeverity().toLowerCase()`、`StatusPill` 的 `status.toLowerCase()`、`truncateText(alert_type)` 的 `.slice` 以及 React child 渲染都会抛 TypeError；② 数组容器合法而混入 null/标量元素时，`sourceItems`、`top_alert_types`、`app_protocol_distribution`、`top_risky_assets`、`severity_distribution`、`trends`、`timeline` 在逐项读属性时抛出 `Cannot read properties of null (reading 'source')`（新增回归测试先失败、修复后通过）。
- 隔离环境临时类型 fuzz：对规范响应体 70 个字段路径 × 5 种替换值（null/string/number/object/array）逐例重新渲染并外包错误边界捕获；修复前记录 50 条崩溃，修复后 `FUZZCRASH` 为 0。临时 fuzz 用例与日志已删除，不参与构建。

### 28.2 总览与共享组件健壮性修复
- `src/frontend/src/api/normalize.ts`：`normalizeOverview` / `normalizeTraffic` 对数组元素做字段收口：字符串字段非 string → 安全默认，数值非有限 → 0/`undefined`，`tags` 非数组 → 空数组；`coercePresent` 只收口**已存在**的字段、缺失字段保持缺失，保留最小对象透传契约（`normalize.test.ts:59`）。null/标量数组元素继续被过滤。
- `src/frontend/src/pages/screen/OverviewPage.tsx`：新增 `objectRows` 并在 `mergeAlerts`、流量趋势、告警趋势、来源、告警类型、应用协议、风险资产、严重度分布统一过滤 null/标量元素；图表与列表空态按过滤后的行数判断；`liveAlertFromEvent` 的 id/title/severity/status 等增加类型守卫，保留安全回退文案（“（无标题告警）”“（无标题事件）”“未知主机”等）。
- 共享渲染 helpers 防漂移：`components/domain/SeverityBadge.tsx`、`StatusPill.tsx`、`MitreBadge.tsx`、`Chips.tsx` 对未知输入使用 `typeof` 守卫并回退既有默认值，避免非字符串输入在 `.toLowerCase()` / `.trim()` 处抛错；合法输入与既有文案/DOM 契约不变。
- 新增回归：`src/frontend/src/api/normalize.overview.test.ts`（2 例）锁定标量收口与过滤；`src/frontend/src/pages/screen/OverviewPage.robustness.test.tsx`（4 例）覆盖规范数据、容器非数组/对象、元素 null/字段错型、overview 与 traffic 同时 null，且断言无错误边界触发。

### 28.3 首屏加载与轮询低风险优化
- 路由级懒加载：`app/routes.tsx` 的页面元素改为 `React.lazy` 动态 import；`router.tsx` 的 `GatedRoute` 保持 `RequireRole` 权限守卫，按 `RequireRole → RouteChunkErrorBoundary(resetKey=pathname) → Suspense(RouteLoading) → route.element` 包裹。30 个页面路径、4 个 `/screen/*` 路由、默认重定向、404、`RouteErrorPage` 契约不变；资源加载失败显示可重试兜底，非 chunk 错误继续冒泡给 `RouteErrorPage`，切换路径清除错误态。新增 `components/RouteChunkBoundary.test.tsx`（5 例）与 `router.lazy.test.tsx`（5 例）。
- `vite.config.ts` 的 `manualChunks` 显式按 node_modules 路径分包并兼容 Windows 路径分隔符：echarts/zrender → `echarts`；react-dom/router/scheduler/tslib → `react`；@tanstack query/table → `query`。此前 echarts 虽是独立 chunk，但被共用的 `tslib` 合并进了 echarts chunk，入口引用 helper 导致 `index.html` 仍 modulepreload 整包 echarts；现在 `tslib` 归入 react，`index.html` 只预加载 index/react/query/CSS，echarts 只在打开图表页时加载。
- 总览实时订阅使用 `OVERVIEW_LIVE_EVENT_TYPES` 剔除每 5 秒一次的 `stats.tick`：该节拍只表示采集统计，不代表总览数据变化，原先会触发 useScreenLive 对 screen 查询失效，使 overview/traffic 每 5 秒丢缓存重取并重置 3s 轮询；alert/incident/attack_chain/probe/capture 等真实变化事件仍触发失活，实时新鲜度不回退。回归第 1 例断言订阅清单含 `alert.created` 且不含 `stats.tick`。

### 28.4 最终自动化验证（2026-12-18 本快照）
| 命令 | 实跑结果 |
| --- | --- |
| `npm --prefix src/frontend run typecheck` | exit 0（`tsc --noEmit` 无输出） |
| `npx vitest run src/api/normalize.test.ts src/api/normalize.overview.test.ts src/pages/screen/OverviewPage.robustness.test.tsx src/components/RouteChunkBoundary.test.tsx src/router.lazy.test.tsx --reporter=verbose`（workdir `src/frontend`） | exit 0；5 个文件 / 32 例全部通过 |
| `npx vitest run --reporter=dot`（workdir `src/frontend`，确认无其他成员测试后单独重跑） | exit 0；98 个文件 / 750 例全部通过，37.43s（仅既有 React Router future flag 警告） |
| `npm --prefix src/frontend run build`（清掉历史并发构建残留 dist 后单独重建） | exit 0；built in 10.02s，dist 115 个文件，`echarts-*.js` 1 个；`index.html` 不再引用 echarts |
- 27.5 / 27.7 记录的 `normalize.test.ts:59` 失败在本轮已修复（`coercePresent` 只改写已存在字段）；27.7 的 102 文件/763 例是 t1 独立重跑记录，t2 临时 scratch 测试清理后同树再跑为 98 文件/750 例全部通过（当前测试文件枚举也是 98），集成后仍须再跑。

### 28.5 构建产物前后对比（同一台机器、zlib level 9 同口径实测）
| 资源 | 改前 | 改后 | 说明 |
| --- | --- | --- | --- |
| 入口 `index-*.js` | 2,070,924 B / gzip 571,597 B | 402,518 B / gzip 124,692 B | 页面代码移出入口；gzip -78.2% |
| `react-*.js` | 208,647 / 68,098 | 211,732 / 69,256 | 归入 tslib 后略增 |
| `query-*.js` | 93,959 / 26,220 | 92,979 / 25,707 | 基本不变 |
| `echarts-*.js` | 770,316 / 257,072，**入口预加载** | 768,377 / 256,188，**懒加载、不在 index.html** | 不进首屏 |
| 首屏初始 JS 合计 | 3,143,846 / 922,987 | 707,229 / 219,655 | raw **-77.50%**，gzip **-76.20%** |
| 首屏 CSS `index-*.css` | 116,874 B | 101,735 B / gzip 17,655 B | raw -12.95% |
- 改后新增的 `OverviewPage-BGGc3Ov1.js` 27,391 B / gzip 8,552 B 为路由懒加载 chunk，仅打开总览时加载；本表仅比较构建产物字节，不等同于实机 LCP/INP。

### 28.6 未验证边界
- 未在真实浏览器中连真实 NDR 前后端/真实登录态/真实 WebSocket 复现并点击错误页；单测为 jsdom + mock ECharts/dashboards/realtime。真实接口若返回与规范完全不同的顶层类型，也仍需集成环境观察；本轮仅证明已构造的形状漂移与空元素可安全降级。
- 无线上原始 error.message/响应，无法证实线上 `Cannot read properties of undefined (reading 'length')` 文案已被逐字消除；需发布后以真实主机验证。
- 懒加载资源失败兜底、路由切换清错仅由单测模拟 dynamic import reject 验证，未在真实静态服务器上断网/删 chunk 实测；部署必须一并发布新的带 hash 的 assets，避免旧 index.html 引用不存在的 chunk。
- 性能只量化了构建产物字节，未做真实网络限速下的 LCP/INP/TTI 或浏览器 Profile；未改后端查询/缓存实现（t3 负责），未做真实大数据表格压力测试。
- 全量绿灯属于当前工作树快照；其他成员并行修改后须在集成阶段独立重跑 typecheck/全量 vitest/build。

---

## 29. 2026-12-18 访问关系图 pointer-events 同名类冲突阻断修复（v1.0.11 / t7）

### 29.1 根因与修复
- t4 真实 Chromium 验收反馈：`src/frontend/src/pages/screen/topology/topology.css:59` 的 `.tj-topology-grid { pointer-events:none }` 原本用于 `TopologyGraph.tsx:655` 的 SVG 背景网格 rect，但 `TopologyPage.tsx` 最外层布局栅格也同时挂了 `tj-topology-grid`。祖先容器的 `pointer-events:none` 被节点按钮、搜索框、关系筛选、关系清单和展开按钮继承，导致整个页面的鼠标命中被阻断（`getComputedStyle(node).pointerEvents === "none"`，`elementsFromPoint` 不含控件）。
- 修复采用“布局类与 SVG 背景类彻底分离 + 背景规则收窄”双保险：`TopologyPage.tsx:350` 布局栅格改为 `tj-screen-grid tj-topology-layout-grid ...`；`topology.css` 的背景规则限定为 `.tj-topology-svg .tj-topology-grid { pointer-events:none; }`，并同步 `@media (max-width:1279px)` 单列行轨选择器为 `.tj-screen-grid.tj-topology-layout-grid`。`TopologyGraph.tsx` 的背景 rect 类名与样式语义保持不变（仍不拦截指针），没有改动接口、文案、`data-testid`、既有交互逻辑或其它页面。

### 29.2 回归测试
- `TopologyPage.test.tsx` 新增「TopologyPage pointer-events 交互契约」用例：测试内把真实 `topology.css` 注入 jsdom `<style>`（结束后 `finally` 移除），用 `getComputedStyle` 校验计算值。布局容器、图谱节点按钮、关系筛选「全部」chip、搜索输入框、右侧关系清单行、展开节点按钮的 `pointer-events` 均不得为 `none`；边 hit path 为 `stroke`；SVG 背景 rect 仍为 `none` 且是页面中唯一 `.tj-topology-grid` 元素。DOM 断言要求布局使用新类且不含旧类。
- 同一用例还以 CSS 源文本防止复发：必须有 `.tj-topology-svg .tj-topology-grid {` 与 `.tj-screen-grid.tj-topology-layout-grid {`，不得出现行首独立的 `.tj-topology-grid {` 或旧的 `.tj-screen-grid.tj-topology-grid {` 规则。原有 58 个拓扑用例未删减、未弱化。

### 29.3 实跑结果（本成员独立运行）
| 命令 | 结果 |
| --- | --- |
| `npm --prefix src/frontend run typecheck` | exit 0（`tsc --noEmit` 无输出） |
| `npx --prefix src/frontend vitest run --root src/frontend src/pages/screen/TopologyPage.test.tsx src/pages/screen/topology --reporter=dot` | exit 0；4 个文件 / 59 个用例全部通过（TopologyPage 18、insights 12、layout 16、view 13）；Duration 9.63s；仅有既有 Tailwind content 配置 warning 与 React Router Future Flag warning |
- 按 t7 约束，本次未运行全量 vitest 或 build（qa-browser 正做验收，避免并行构建冲突）；集成后仍须由验收方独立全量/构建与真实浏览器复验。

### 29.4 未验证边界
- 本成员未重跑真实 Chromium 的真实鼠标命中/E2E；回归证明的是加载实际 CSS 后 jsdom 计算的 `pointer-events` 与源码规则隔离，真实浏览器中的元素命中、拖拽/滚轮/触摸仍需 t4/qa-browser 复验。
- 本修复未修改 `TopologyGraph.tsx`；背景 rect 的 `pointer-events:none` 语义和 SVG 自身 `pointer-events:none` 由既有样式保留，边命中仍依靠 `.tj-topology-edge-hit { pointer-events:stroke }`。

---
## 30. 2026-12-18 访问关系图 3D 动态场景重构（需求 5 / t1）

### 30.1 范围与交付
- 仅修改/新增：`src/frontend/src/pages/screen/TopologyPage.tsx`、`src/frontend/src/pages/screen/TopologyPage.test.tsx`、`src/frontend/src/pages/screen/topology/TopologyGraph.tsx`、`src/frontend/src/pages/screen/topology/topology3d.ts`、`src/frontend/src/pages/screen/topology/topology3d.test.ts`、`src/frontend/src/pages/screen/topology/topology.css`，以及本节 `src/docs/UI_QA.md`。未改共享 `ScreenLayout`/`ViewportControls`/后端/依赖，未提交、未改版本号、未发布。
- 既有右侧风险节点、Top 流量、关系/邻接/probe 归属/下钻清单、搜索与关系类型筛选逻辑保留；`TopologyPage.tsx` 只调整 3D 说明文案、图容器最小高度与手势提示。

### 30.2 三维呈现、操作与滚动
- **确定性透视相机（无新依赖）**：新增 `topology3d.ts` 的纯函数相机与投影。场景 1060×690、焦距 920；外部端点/内部资产/采集探针分别落在不同半径与高度的轨道，环内均匀分布、超出容量升到下一层环；每个节点由 `projectTopologyPoint` 做 yaw/pitch 透视投影，以投影深度写 `data-depth`、节点 z-index 和透视缩放，SVG 绘制落地光柱、轨道环与按 key 固定的二次贝塞尔连线。未引入 three.js/WebGL，3D 是 SVG/DOM 的实时透视投影，不是预录动画。
- **方向/流量/涉警**：连线在目的节点前收束为方向箭头，`marker-end` 按 normal/risky/selected/active/dim 五种语义着色；线宽继续由真实流量产出 `strokeWidth`；涉警边继续有 glow + flow + stream 动效与非涉警 pulse，节点沿用 critical/high 风险属性、告警徽标与强调色。选中节点只保留一跳邻接关系高亮，其余变暗；选中/悬停关系有独立箭头/标签，选中关系显示流量与告警标签。变暗节点仍可点击切换选中（不通过 `pointer-events:none` 禁用）。
- **旋转/缩放/平移/重置**：左键拖拽旋转（3px 阈值防误触）；Shift+拖拽或右键拖拽平移；方向键环绕（←/→ 偏航 12°、↑/↓ 俯仰 8°），Shift+方向键平移 36px；+/- 或既有 ViewportControls 按钮乘性缩放（0.5×–3.5×，步进 1.25），0/Escape/复位按钮重置 yaw/pitch/zoom/pan；节点、边命中、展开按钮与控件区 pointerdown 不触发相机拖拽。舞台有可见 focus 样式；原节点/关系 aria-label、aria-pressed、Enter/Space、双击下钻仍保留。
- **不吞页面滚动**：滚轮默认是页面/网格纵向滚动——舞台 native `wheel` 监听在默认模式不调用 preventDefault、不改变相机；只有显式切换「滚轮缩放」（`topology-wheel-mode`，aria-pressed=true、文案切换）或 Ctrl/⌘+滚轮才 preventDefault 并缩放。根容器同时带共享滚轮缩放所需的 `data-zoom-pan-ignore` / `data-zoom-pan-wheel-ignore`，避免外层大屏把拓扑内滚轮劫持为整屏放大。
- **滚动容器与响应式**：`.tj-screen-grid.tj-topology-layout-grid { overflow-y:auto; overscroll-behavior:contain; align-content:start }` 在全部宽度启用纵向滚动；拓扑图面板最小高提升到 620px（`sm` 680px、`xl` 保留 620px），图包装 min-height 480/520px，让固定满屏的 ScreenLayout 内也能纵向滚动到图下方与右侧详情。窄屏仍单列、行轨 max-content；已有四主题 token 继续驱动节点/轨道/箭头颜色；reduced-motion 关闭 pulse/beacon/transition，暂停时移除流线节点仅保留静态几何。
- **实时契约**：刷新数据仅重算投影节点/连线，不重置相机（相同 `scopeKey` 保留旋转、俯仰、缩放、平移与展开层），切时间窗/含探针/网段等 scope 变化才复位相机与折叠。暂停/恢复、时间窗、搜索、关系类型筛选、含探针、四主题与既有 `data-testid` 均保持；新增 `topology-camera-readout`、`topology-wheel-mode` 增量钩子，`data-yaw`/`data-pitch`/`data-pan-x`/`data-pan-y`/`data-projection="perspective"`/`data-wheel-mode` 用于可测状态。

### 30.3 新增/更新测试
- 新增 `topology/topology3d.test.ts`（11 例）：初始相机与独立副本、yaw/pitch/pan 归一化夹紧与非法输入、zoom 边界与 1.25 步进、transform 字符串（平移/缩放不包含旋转）、三轨道不同半径/高度与超容量换环、索引防御、投影中心/透视近大远小/旋转俯仰变化/自适应 fit、65 点闭合轨道环、确定性贝塞尔与零长度防 NaN、标签锚点分离。
- 更新 `TopologyPage.test.tsx`：图层/轨道断言改透视 3D（偏航/俯仰/深度/节点 style.left 变化而旋转不改 CSS transform）；方向键旋转、Shift+方向键平移、Escape/0 复位；普通滚轮不取消且不缩放、显式切换后滚轮缩放并取消、Ctrl+滚轮始终缩放、切回滚动后恢复；左键拖拽旋转而非平移；拖拽节点不移动相机；3px 抖动阈值；Shift/右键平移；pointercancel 收尾；实时刷新同 scope 保持 yaw/zoom/transform；暂停移除涉警 flow/glow 且恢复后重现；原有节点/关系选中、搜索、筛选、展开、空态、探针归属与错误态回归保留。
- 加强原 pointer-events 用例：实际注入 CSS 读取 computed 值，验证滚动网格 `overflow-y:auto`、滚轮模式/缩放控件/展开按钮/边命中均命中可用；选中节点后变暗的其它节点 computed pointer-events 仍非 none 且能点击切换选中；防回归断言 3D 变暗节点规则不得含 pointer-events:none、滚轮按钮样式存在。既有 `topologyLayout`(16)、`topologyInsights`(12)、`topologyView`(13) 未改动。

### 30.4 本成员实跑结果
| 命令 | 结果 |
| --- | --- |
| `npx vitest run src/pages/screen/TopologyPage.test.tsx src/pages/screen/topology --reporter=dot`（workdir `src/frontend`，最终改动后） | exit 0；5 个文件 / 70 个用例全部通过，Duration 8.69s（仅既有 React Router Future Flag 警告） |
| `npm test -- --reporter=dot`（workdir `src/frontend`，最终改动后复跑） | exit 0；99 个文件 / 764 个用例全部通过，Duration 34.95s（仅既有 React Router future flag 警告；其它页面的 act 警告属既有基线） |
| `npm run build`（workdir `src/frontend`，最终改动后；含 `tsc --noEmit`） | exit 0；built in 12.77s；`TopologyPage-DtYvNdud.js` 60.81 kB / gzip 19.48 kB |
| `npm run typecheck`（workdir `src/frontend`，最终改动后复跑） | exit 0（tsc --noEmit 无输出/无错误） |

### 30.5 未验证边界（必须由独立浏览器验收/集成补证）
- 上述交互均为 jsdom 中 React Testing Library 的合成 PointerEvent/MouseEvent/WheelEvent 与 mock dashboards/react-query；没有在真实 Chromium/Edge 里连真实登录态、后端与 WebSocket 操作。真实 pointer capture、命中测试、滚轮是否确实驱动网格滚动、触控板/触摸手感、标签在特定分辨率的遮挡和边距未做浏览器级证明；普通滚轮的 `dispatchEvent` 返回 true 只能证明监听在这一层没有 preventDefault，不等于真实页面滚动量已验收。
- 未做 1920×1080、1440×900、390px 宽及四主题的真实截图/独立视觉走查；节点随透视缩放和轨道排布的拥挤程度、对比度、可读性、顶部读占据窄屏是否与控件重叠、右侧下钻是否可滚到，仍需 qa-browser/实机验证。
- 未做帧率/内存性能测量或大节点规模压力测试；未验证 `prefers-reduced-motion` 与 `data-reduce-motion=true` 在真实浏览器动画行为（仅 CSS 规则/组件条件渲染）。
- 全量绿灯是该工作树时点快照；此后其他成员如再改共享代码需集成阶段重新 typecheck/全量 vitest/build。未提交、未改版本、未发布；不得将本节当作真机发布通过结论。

---

## 31. 2026-12-18 态势总览 CanvasGradient.addColorStop 颜色根因修复（需求10 / t4）

### 31.1 根因链与复现边界
- `addColorStop` 的异常来自 ECharts 的 Canvas 渲染层：zrender `canvas/helper.js:getCanvasGradient` 把每个 `colorStops[i].color` 直接传给浏览器，未验证；其 `tool/color.js:parse` 只支持 legacy 命名色、#hex、逗号 rgb/rgba/hsl/hsla。`animation/Animator.js:Track` 对渐变 stop 先 `color.parse()`，再做关键帧插值。缺失/null stop 可产生题述 `The value provided ('undefined') could not be parsed as a color.`；非有限 offset 另有 non-finite 异常。
- 现有 resolver 虽把 CSS 表达式交给隐藏探针 `getComputedStyle`，但按现代 CSS Color 4 输出 `color(srgb 0.184314 0.713726 0.85098 / 0.34)`。它在 Chromium 原生 canvas 可画，却不被 zrender `color.parse` 识别：独立 zrender 的真实动画探针用该 computed 值作渐变起止色收到约 103 条 `TypeError: Cannot read properties of undefined (reading '0')`（Track.step → interpolate1DArray）；直接向 ECharts 传原始 `color-mix(...)` 或缺失 color 的 stop 可复现 addColorStop 异常。另，缺失自定义属性但语法可解析的 `var(--missing)` 会被浏览器算成 currentColor（深色浅色主题为白/黑），旧 resolver 会缓存这个假颜色。
- **诚实边界**：当前工作树用实际 `OverviewPage` + 实际 `buildTrafficTrendOption`、EChart/zrender、四套真实主题 token 在 Headless Chromium 的页面级夹具中（route 拦截 API 返回规范真实形状），修复前也未复现题述 `'undefined'` 的整页报错；观察到的是每次绘图的渐变 stop 为 `color(srgb ...)`。因此这里修的是已证实的颜色格式不兼容与渐变输入边界，不声称拿到了线上原始响应/堆栈或已逐字重现线上总览崩溃。
- 错误文案定位应区分同步 React 渲染与异步 canvas：路由级 `pages/errors/RouteErrorPage.tsx`（errorElement）及 `PageErrorBoundary` 只接住其子树渲染/生命周期异常；zrender 动画帧中的 `addColorStop` 可仅作为 window `pageerror` 出现，不必然被 React boundary 捕获。本修复不改错误文案、不吞异常、不增加 try/catch；从输入源消除非法颜色。

### 31.2 根因修复
- `src/frontend/src/charts/cssColor.ts`：新增纯函数 `normalizeCanvasColor`，把 `color(srgb r g b / a)`（通道支持 0..1 与百分比、alpha clamp）规范成 zrender 可解析的 legacy `rgba(...)`；只放行已支持的 legacy 颜色，其余返回 null。`createCssColorResolver` 对语法非法表达式、缺失且无 fallback 的变量、未知计算值统一回退 `transparent`（只替换非法颜色，不改业务文案/数据/布局）；保留探针 `transition:none!important` 防主题切换读到中间色。
- 共享 EChart 入口的 `resolveChartOption` 对 `linear`/`radial` 渐变的 `colorStops` 做局部输入防御：null/非对象 stop 补为透明并均分 offset，非有限 offset 按序均分，有限 offset clamp 到 [0,1]，缺失/错型/非法 stop.color 回退透明；stop.color 只解析一次，合法额外字段保留。用 WeakMap 保存净化后的克隆，支持共享对象、数组别名与循环引用；不修改调用方 option。全部图表都走共享 EChart（生产 `echarts.init` 仅 `charts/EChart.tsx` 一处），共享 resolver 同时覆盖柱状图、主机监控等标量 `var()/color-mix()` 颜色，无需各页自行 try/catch。
- `src/frontend/src/charts/TrendChart.tsx`：保留既有空数组/坏行防御；非字符串/空串 `series.color` 回退主题色。共享 `withAlpha` 不再对 undefined 调 `.trim()`；非法/非有限 alpha、非法颜色安全回退；合法 6 位 #hex 仍输出 `rgba(r,g,b,a)`，CSS 表达式仍交给共享 resolver，最后仍由 EChart 渐变边界兜底。未改队友既有 EChart 生命周期/ResizeObserver 改动。

### 31.3 回归测试与自动化验证
- 新增 `src/frontend/src/charts/cssColor.test.ts`（16 例）：四主题真实 computed 色（xuanqing 47/182/217、haoyue 11/118/149、liujin 219/166/62、qinglan 62/198/168，alpha 34%/2%）转 legacy rgba；百分比/`none`/越界/非法输入；缺失 CSS 变量与 fallback；梯度 stop 缺字段、null/undefined/NaN/±Infinity/错型、offset 均分与 clamp、不修改入参、共享引用/循环、函数与 HTML 不误改；真实 `buildTrafficTrendOption` 经 resolver 后不再含原始 color-mix；`withAlpha` 正常与畸形输入。
- 新增 `src/frontend/src/charts/cssColorEChart.test.tsx`（2 例）：mock echarts/core 记录 setOption，真实 EChart + StrictMode + 真实实时/24h traffic option。严格模式只保留一个活动实例；输出渐变仅 2 个渐隐 stop、合法 legacy 颜色且原 option 不变；更新 themeVersion 只 setOption 不 dispose；同一图表 rerender 切 24h 复用实例；向活动图表注入 NaN/Infinity/null stop 与 color-mix 的更新被规范为 offset [0,1/3,2/3,1] 且颜色合法。既有 arrayProps/EChart/theme/overviewTrafficOption/OverviewPage.robustness 套件保持通过。

| 命令（workdir `src/frontend`） | 最终实跑结果 |
| --- | --- |
| `npm.cmd run typecheck` | exit 0，`tsc --noEmit` 无错误 |
| `npm.cmd test -- --run src/charts/cssColor.test.ts src/charts/cssColorEChart.test.tsx src/charts/arrayProps.test.tsx src/charts/EChart.test.tsx src/charts/theme.test.ts src/pages/screen/overviewTrafficOption.test.ts src/pages/screen/OverviewPage.robustness.test.tsx` | 最终新增集成例单独复跑 1 文件/2 例通过；此前其余 6 文件/38 例通过（初次新增集成例的 mount 目标写法已修正后复跑） |
| `npm.cmd test` | exit 0；101 个文件 / 782 个用例通过，68.50s；stderr 仅既有 React Router Future Flag warnings |
| `npm.cmd run build` | exit 0；Vite built in 26.07s，tsc + 生产 bundle 成功（含更新后的 EChart/OverviewPage 分包） |

### 31.4 真实 Chromium 页面级复验（非后端 E2E）
- 环境：已装 Chrome Headless（Chromium 158）、已装 Python Playwright；临时 esbuild 入口（均已删除，不参与产品构建）挂真实 React `OverviewPage`、QueryClient/MemoryRouter、真实图表与样式 token/构建 CSS，`page.route` 以规范 overview/traffic JSON 按 window 应答；安装 `CanvasGradient.prototype.addColorStop` 记录包装（不是无效的 CanvasRenderingContext2D 方法），同时监听 pageerror 与 console.error。
- 修复前 default：三画布尺寸约 217×238、679×282、679×170，实际记录的 stop 是 `color(srgb 0.184314 0.713726 0.85098 / 0.34|0.02)`。修复后 default：stop 仅 `rgba(47,182,217,0.34)` / `rgba(47,182,217,0.02)`，bad=0、pageerror=[]、console.error=[]；实时/历史真实数据形式无空态崩溃。
- 串行变体均 exit 0、badCount=0、errors=[]：畸形 overview/traffic（null/错型容器与字段）；StrictMode default 与 malformed（开发态 API 各请求两次但无错误）；stress 连续 5 次主题（xuanqing→haoyue→liujin→qinglan→xuanqing）再真实点击 1H/6H/24H/7D/30D/实时。stress 观察到 312 次 addColorStop 全为合法 legacy rgba、3 画布仍在且活动图尺寸正常，请求按切换窗口对齐并最终回 realtime。
- 临时探针（`output/t4-probe/`、`src/frontend/t4-zr-entry.ts`、`src/frontend/t4-overview-entry.tsx` 及 Python 缓存）用后清理，非正式交付；证据为实际命令输出与截图（截图亦为临时输出）。

### 31.5 未验证边界
- 页面级 Chromium 复验是固定规范/畸形 API 夹具的前端自治验证，不是连接运行中 NDR 后端、真实认证/WebSocket、真实数据库响应与实体机的发布验收；当前正常数据未直接复现题述 `'undefined'` 的整页异常，需在目标机升级后观察真实日志/窗口刷新行为。
- 真实浏览器只实测本机已装 Chromium；未测 Firefox/Safari/旧 WebView、ECharts SSR、Canvas 原生 export。`transparent` 是非法 stop 的局部降级语义（该 stop 不再着色），未替用户改数据，也未保证它看起来与原本合法主题色一致。
- 全量绿灯与 build 是当前工作树时点快照；并行队友仍可能调整共享文件，集成/发布前需独立复跑。未改版本、未提交、未发布。

---
## 32. 2026-12-18 3D 地理态势地球、攻击详情联动与实时稳定性（需求 6 / t2）

### 32.1 范围与实现边界
- 本任务前端改动：`pages/screen/GeoPage.tsx`、`worldMap.ts`、新增 `geoGlobe.ts` / `GeoAttackDetail.tsx` 及对应测试；`realtime/ws.ts` / `hooks.ts`、`app/RealtimeBridge.tsx`、`layouts/ScreenLayout.tsx` 及对应测试；`pages/screen/screen.css`（追加 GEO 3D/滚动样式）。文档仅追加本节。未改后端、接口契约、依赖、版本号，未提交、未发布。
- 未新增 three.js/WebGL：新 `geoGlobe.ts` 用纯函数正交投影构建 3D 球体，陆地由 world-atlas 经纬度环逐帧裁剪重投影、经纬网采样可见段；运行真实数据但仍是 SVG/DOM 渲染。新 `GeoAttackDetail.tsx` 仅使用现有 captureApi.flows / alertsOpsApi.list / incidentsApi.list 按需补齐明细。

### 32.2 球面交互、方向与区域定位
- 地图 `geo-map` 保留 group/tabIndex 语义，增量 `data-projection="orthographic-3d"`、`data-lon`/`data-lat`、`data-zoom`、`data-motion`。左键拖拽旋转（3px 阈值，pointer capture/cancel）；Shift 或右键拖拽平移；滚轮/双指缩放（`passive:false`）；+/- 或 ViewportControls（`geo-viewport-*`）缩放，0/Escape/复位按钮复位。方向键旋转、Shift+方向键平移；控件、标记和边缘不会误触发手势。`geo-camera-readout` 显示球心经度/纬度/缩放；`data-reduce-motion` 或系统 reduced-motion 时停自动轮播与动态粒子，用户输入停轮播。
- 攻击弧线使用经纬度三点球面插值（大圆）与弧高，正反面裁剪只画可见段。末端绘制实心方向箭头（`data-geo-direction-arrow`），箭头沿终点切线；可减少动态时弧上显示 `animateMotion` 流动粒子 `.tj-geo-flow-dot`。线宽由真实 flows/严重度加权，正常/可疑/恶意的色与图例保留；轮播聚焦加 halo/终点 ping。悬停/聚焦/键盘可操作，箭头为 `aria-hidden`、弧标题说明源→目的及流量/会话/告警。
- 国家/地区排行点击按该国家首个（流量最大）点位经纬度调用 `focusGlobeLocation` 定位并选中，相机缩放至少 2×，不再依赖旧静态投影坐标。国家名用既有 `countryNameZh`/数据名映射中文；`displayCountryName` 的未知/内部/XX 处理保持，城市显示原文不翻译。

### 32.3 点位、攻击弧与实时流详情联动
- 点位/选中卡展示 IP、威胁/国家或内部/未知徽章、中文国家、原始城市、经纬度（4 位小数，仅非内网有效值；否则 —）、ASN/组织、流量/会话/告警/攻击类型，并保留“检索该 IP 的全流量”。未知 GeoIP 公网点仍可列/选中且不会伪造坐标。
- 点击弧线或实时攻击流条目（Enter/Space 可达）打开 `geo-attack-detail` ScreenDetailDialog（aria-modal、Esc/遮罩关闭、焦点返回），同时锁定/聚焦该弧并停轮播。聚合区用已有 GeoArc/GeoPoint 展示源/目的、中文国名+原文城市、经纬度、流量、会话、告警、攻击类型；不会在缺失字段时编造。
- 详情内按当前时间窗、当前流向请求 `/capture/flows`（最多 5 条，取协议、应用协议、源/目的端口、时间、字节），并对源目的/反向告警和事件各查一次后按 id 去重（每条最多 5）。`geoDetailWindowRange` 为 30d 明细显式限定 30×24h，避免明细接口退化为默认 24h（既有聚合的 30d 约定不变）。Flow 缺失/未知显示 —；请求中/失败可重试/空态明确写“当前时间窗未返回”，不把空结果说成无攻击。底部提供处置入口：源/目的全流量检索、告警中心、事件工作台；事件提供打开事件攻击链 `/events/{id}?tab=attack-chain` 与大屏攻击链 `/screen/attack-chain?incident={id}`。实时的单条地理弧接口本身不含端口/协议/时间/事件 ID，所以这些必须由点击后的真实关联查询补齐。

### 32.4 列表滚动、固定高度与不吞滚动
- 实时攻击流不再只显示前 6 条：全部当前窗口弧线放在固定高度滚动区（约 286px 面板、内部 min-h-0 flex-1 overflow-y-auto），国家/地区排行独立 flex/min-height～max-height 滚动，未知位置 194px 固定面板滚动。三栏均设置 `tj-geo-scroll`（overflow-y:auto、overscroll-behavior:contain）与 `data-zoom-pan-ignore`/`data-zoom-pan-wheel-ignore`，外层 ScreenLayout 不再把列表滚轮劫持为整屏缩放。
- 全页/主网格及窄屏响应式：`.tj-screen-grid.tj-geo-layout-grid` 可纵向滚动；地图最小高 520px，窄屏降低但仍可滚到右栏；四主题继续使用 `--tj-*` token。地图的滚轮捕获仅在地图自身，右栏滚动区不拦截；地图内滚轮缩放不会造成整屏缩放。

### 32.5 刷新风暴与 WS 降级的根因修复
- **Geo 查询合并**：不再用通用 `useScreenLive` 的整前缀失效；直接订阅 WS 类型，只在 realtime 下、距上次实际请求至少 10 秒（`MIN_GEO_REFRESH_MS`）才失效当前 exact `['screen','geo',win]` active 查询。短时间多个事件共享一个 timer；同窗口的刷新不清相机/展开/选中，不会为每条 stats/alert 重复请求。`refetchInterval` 仍尊重 realtime/暂停/页面隐藏/错误退避，但给基础间隔设 10 秒下限，避免轮询与 WS 叠加。ScreenLayout 的 15 秒软刷新明确跳过 Geo。切时间窗会清选中/锁定/详情/轮播并 reset 相机，并重新走该窗口查询。
- **重连去重**：`RealtimeClient.start()` 在 connected/connecting/reconnecting、socket 或票据在途、退避 timer 存在时幂等返回；`scheduleReconnect` 只保留一个 timer、不重置退避；旧 socket 的重复 onclose 不另起请求；stop 使在途票据序列失效。ticket 请求仍单飞，401 仅刷新后重试一次。
- **错误可解释**：连接快照增量 ` {status, issue} `（issue: ticket/auth/connection/null），新增 `useWsConnection`；ticket 503/网络/畸形响应、认证刷新失败或无令牌、已连后断开分别进入 ticket/auth/connection 状态并退避重试，`getConnectionSnapshot` 引用稳定。ScreenLayout 底栏新增 `ScreenWsIssue`：非 connected 且 issue 非空显示 `screen-ws-issue`（role=alert，title 说明自动退避且页面轮询保持更新）；原 WS 状态标签保留。
- **桥接失效合并**：`RealtimeBridge` 用可单测的 `createRealtimeInvalidationScheduler`：alert.* / broadcast.* 在 350ms 窗口只各触发一次对应 key，重连回调在 500ms 窗口只触发一次全量活跃查询失效（不叠加成多次），并统一 `refetchType:'active'`，不再刷新无活跃观察者的缓存；卸载清 timer/回调并 stop。这样即使多次重连或一串事件也只产生有界请求。注意这是限流/单飞请求风暴修复，不是宣称后端或网络事件本身消失。

### 32.6 新增/更新测试与本成员实跑证据
- `pages/screen/geoGlobe.test.ts`（6 例）：正交球初始朝中国、背面美国不可见；旋转归一化/纬度夹紧；缩放滚轮边界/平移/复位/聚焦；陆地裁剪与经纬网路径全为有限 SVG 指令并随相机改变；大圆弧可见/背面隐藏/方向切线。`GeoPage.runtime.test.tsx`（11 例）：真实 GeoPage + 路由/QueryClient，mock 地理聚合与三详情 API；3D 投影/方向箭头/粒子、键鼠旋转缩放复位、国家点击区域定位、原文城市/中文国/经纬度/ASN、未知 —、点弧三 API 当前+反向与去重/空错态/重试/关闭、实时流全部条目点击详情、刷新保相机、切窗复位路由、31 秒内持续 WS 事件查询次数有界、CSS 滚动/ignore 规则、GeoIP 缺失空态。既有 `GeoPage.test.ts` 的导出文案 5 例保持。
- 相邻既有纯函数 `geoArcs.test.ts` / `geoState.test.ts` / `realtime.test.ts` / `useScreenLiveWindow.test.tsx` 回归保持。新增 `GeoAttackDetail.window.test.ts`（2 例：30d 详情显式 30×24h 边界、实时 60 秒保持）；`realtime/ws.test.ts`（5 例：ticket 503 退避与幂等、401 刷新失败/无令牌 auth、连接断开单飞与重连回调一次、stop 丢弃在途票据、4401 刷新失败退避）；`app/RealtimeBridge.test.tsx`（5 例：事件 350ms 合并、多次重连 500ms 合并且不与事件叠加、dispose、组件认证/卸载、未认证 stop）；`layouts/ScreenLayout.wsIssue.test.tsx`（2 例：ticket 文案/role/title/轮询说明、auth/connection 与 connected/null 不误报）。

| 命令（workdir `src/frontend`，最终改动后） | 本成员实跑结果 |
| --- | --- |
| `npm.cmd run typecheck` | exit 0（tsc --noEmit 无错误；修完测试 mock 签名后复跑） |
| `npx vitest run src/pages/screen/geoGlobe.test.ts src/pages/screen/GeoPage.test.ts src/pages/screen/GeoPage.runtime.test.tsx src/pages/screen/geoArcs.test.ts src/pages/screen/geoState.test.ts src/pages/screen/realtime.test.ts src/pages/screen/useScreenLiveWindow.test.tsx src/realtime/ws.test.ts src/app/RealtimeBridge.test.tsx src/layouts/ScreenLayout.wsIssue.test.tsx --reporter=dot` | exit 0；10 个文件 / 69 个用例通过 |
| `npx vitest run src/pages/screen/GeoAttackDetail.window.test.ts src/pages/screen/GeoPage.runtime.test.tsx --reporter=dot`（最终明细时间窗改动后复跑） | exit 0；2 个文件 / 13 个用例通过（其余 8 个定向文件在合并时已通过） |
| `npm.cmd test -- --reporter=dot`（最终明细时间窗改动后复跑） | exit 0；107 个文件 / 813 个用例全部通过，Duration 74.79s；stderr 为工作树既有的 React Router Future Flag/act 警告 |
| `npm.cmd run build`（最终明细时间窗改动后复跑） | exit 0；Vite 24.62s，tsc+生产 bundle 成功；GeoPage 分包约 118.03 kB / gzip 43.93 kB（包含离线世界地图几何，非声称性能测量） |

### 32.7 未验证边界（不可当作真机验收）
- 未做真实 Chromium/Edge 的页面级或 E2E 验证；当前仅 jsdom + React Testing Library 的合成 Pointer/Wheel/Keyboard 事件与 mock API/WebSocket。真实滚轮在固定高度列表中是否顺畅（需确认不被 `.tj-screen-root`/ScreenLayout 捕获）、地图 pointer capture、触摸板双指、球面陆地大量路径点的帧率/CPU/内存、真实投影在 1920×1080/1440×900/390px 与四主题的可读性/对比度/标签遮挡均未用截图或性能采样证明。高纬陆地/极区裁剪与流动粒子观感尤其需要独立浏览器走查。
- 详情 API 使用路由测试 mock 验证调用方向与 UI；未连接运行中的后端验证 `/capture/flows`、`/alerts`、`/incidents` 的真实返回字段、权限、时区/时间窗边界与大数据耗时。GeoArc 本身没有 port/protocol/time/incident_id，点击后查询若当前窗口无对应记录会显示 —/空态，这是接口事实，不是补造字段。
- WS 稳定性测试用 FakeSocket/fake timers 验证单飞、退避、快照与合并调度；未对真实网络断连、刷新并发/过期、代理超时、WebSocket 服务端限流与后端高并发查询压力做实测。`fetchWsTicket` 仍沿用既有 fetch 行为（无新增 AbortController 超时）；若请求永久 pending，旧连接/票据状态会等待实际网络层结算。
- 全量 107/813 与 build 是本任务结束时的共享工作树快照，包含队友并行改动；集成/发布前仍需独立复跑与浏览器验收。未提交、未改版本、未发布；本节不构成需求 6 的独立验收通过结论。

---
## 33. 2026-12-18 四主题可读性与对比度修复（需求 4 / t5）

### 33.1 范围与结论
- 本任务只改前端样式/组件/测试与本节文档：四主题设计令牌、Tailwind 主题别名、共享控件与页面内文字/图标语义色、禁用/低强调态；不改接口、布局结构、业务文案、依赖、版本号，不提交、不发布、不读凭据。共享工作树包含队友改动，本节只声明本成员实际修复与验证的内容，不代替独立验收。
- 修复前检查台实测：四主题分别有 47 / 60 / 32 / 34 个文字节点对比度低于 4.5:1，最低仅 1.52 / 1.37 / 1.59 / 1.62；禁用态用透明度整体淡出、深朱红直接作正文/危险按钮前景、Tailwind 默认调色板泄漏均会削弱主题语义。修复后对最终构建 CSS 复测：四主题各 150 个文字节点全部达标，最低分别 4.83 / 5.12 / 4.70 / 5.42，pageErrors=0。

### 33.2 根因与修复
- **中性文字等级在表面色上不足**：`text-3` 在部分 `bg-3/bg-4` 失落 AA，`text-4`（时间、辅助说明、SQL 行号、空值等真实正文）在四主题所有底色都不足。重新校准四套主题的 text-3/text-4，保留一级到四级对比度递减；在 `bg-0…bg-4` 上四主题 text-3 均 ≥5:1，text-4 均 ≥4.65:1（最终字面令牌见 `src/frontend/src/styles/tokens.css`，由实跑测试逐主题读取校验）。
- **强调色两种角色混用**：饱和 `cyan-500/gold-500/cinnabar-500` 用于实心背景、图表线/柱；软色底上的前景改用 400 档，暗底提亮、浅底皓月压深；`gold-500` 同时作为正文色单独保证浅底及软色底可读；`ok/warn/simulated/sev-high/sev-low/sev-info` 全部重新校准。`sev-critical` 使用亮朱 `cinnabar-400`，`sev-medium` 使用 `gold-400`；`danger` 仍别名 `cinnabar-500` 仅作填充语义，不再直接用它写正文。
- **实心按钮前景错误**：主按钮按压态原先把深色 `ink-1` 放到更暗的 `cyan-700`，四主题不达标；危险按钮在 `cinnabar-600/500` 上使用 `ink-1`，多主题不达标。现主按钮按压态保留 `on-accent`；危险按钮使用 `bg-cinnabar-500 text-on-accent hover:bg-cinnabar-400`；轮廓危险按钮文字用 `cinnabar-400`。`on-accent/on-gold/on-ok` 按实际强调底逐一验证。
- **禁用/弱化不能靠整体透明度**：Button/IconButton、Input/Textarea/Select、Checkbox/Switch/Radio/Slider、Tabs、DateRangePicker 及页面的关键禁用/辅助文字，不再使用会连带降低已校准前景色的 `opacity-45/50` 或等价低透明度，而降级到已通过对比度的中性/语义文字色；Banner 关闭键、帮助/延迟文字等也移除低透明度。剩余透明度只用于网格/光晕/装饰线段/图标等非正文装饰，不把这些装饰当成文字验证。
- **Tailwind 扩展默认调色板泄漏与缺映射**：`extend.colors.cyan/gold/cinnabar` 合并默认色板曾令 `text-cyan-300` 编译成固定 `rgb(103 232 249)`、未知变量；`gold-300`、`cinnabar-300/400` 等没有稳定令牌规则。现明确映射 `cyan-200/300 → var(--tj-cyan-400)`、`gold-300/400 → var(--tj-gold-400)`、`cinnabar-300/400 → var(--tj-cinnabar-400)`；源码内不再用 `text-cyan-500`、`text-cinnabar-500`、`text-danger` 作前景。构建产物 `index-dVDFa-JJ.css` 实查上述别名分组均为 `var(--tj-*)`，不含旧 disabled opacity 规则或 `text-danger` 前景规则。
- **图表同源验证**：`charts/theme.ts` 的轴、图例、标题、空态及系列色均引用 `--tj-*`，无裸十六进制；提升 text-3 后真实 ECharts 轴/图例随四主题更新。八系列色保持区分度，其中仅皓月 `--tj-chart-7` 由 `#c66a1c` 加深到 `#bf6517`，避免浅色抬升表面非文本图形对比度不足；默认色板逐主题、逐 `bg-0…bg-4` 均 ≥3:1。共享 `TrendChart` 自定义系列色与颜色防御沿用 t4 的根因修复，不重复认领 t4 的 EChart/cssColor 改动。

#### 33.2.1 本任务直接改写的四主题关键令牌（其余语义色同文件；测试不复制预期色值）
| 主题 | text-3 | text-4 | cyan-400 | cyan-700 | gold-500 | gold-400 | cinnabar-400 | cinnabar-500 | cinnabar-600 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 玄青 xuanqing | `#93a2b3` | `#8b9cb3` | `#55cdeb` | `#1d89a9` | `#d7b56a` | `#f1daa6` | `#ffa28f` | `#e0503c` | `#d54739` |
| 皓月 haoyue | `#4f5f72` | `#536478` | `#09617a` | `#07546b` | `#704d12` | `#754f0f` | `#9e321f` | `#c23b2b` | `#a62e20` |
| 鎏金 liujin | `#a89a82` | `#a2937e` | `#f3ca73` | `#a67824` | `#f2d691` | `#f8e7ba` | `#fca98e` | `#d9573c` | `#b9422c` |
| 青岚 qinglan | `#99b4ad` | `#8eb0a7` | `#6fdfc4` | `#1f917a` | `#d9c480` | `#ecdda1` | `#ffb29f` | `#e0604c` | `#c24a36` |

### 33.3 共享颜色工具与新增回归
- 新增 `src/frontend/src/styles/themeContrast.test.ts`（10 例），直接解析生产 `tokens.css`、递归解别名并按实际 alpha 合成，不复制色板常量；覆盖四主题中性层级、语义前景、软色底前景、实心强调底 on-*、八系列图形色、图表/主题配置引用同一 token、Tailwind 颜色叶子全为有效 var 映射、共享控件及源码禁用透明度扫描。最终单独复跑 10/10 通过。
- 相关前端全量保持通过，包含 t4 `cssColor/EChart`、t1 概览韧性及队友图表、Geo 实时、拓扑等用例。命令与最终实跑结果如下（workdir `src/frontend`）：

| 命令 | 最终结果 |
| --- | --- |
| `npm.cmd run typecheck` | exit 0，`tsc --noEmit` 无错误（含新增测试） |
| `npm.cmd test -- src/styles/themeContrast.test.ts` | exit 0，1 文件 / 10 例通过 |
| `npm.cmd test -- src/components/ui src/components/domain src/components/ops/QuietHoursEditor.test.tsx src/pages/screen/OverviewPage.robustness.test.tsx src/pages/screen/AttackChainPage.mitre.test.tsx src/charts` | exit 0，11 文件 / 55 例通过 |
| `npm.cmd test` | exit 0，108 文件 / 823 例全部通过，76.92s；stderr 仅既有 React Router Future Flag 警告 |
| `npm.cmd run build` | exit 0，Vite 28.99s；最终 CSS `dist/assets/index-dVDFa-JJ.css`（105637 bytes），主入口 `index--q6lyXHp.js`，产品源码与令牌已进入构建 |

### 33.4 真实 Chromium 计算值、交互与前后证据
- 环境：已安装 Chrome Headless + Playwright，Windows；夹具与脚本留存 `output/t5-contrast/`，不参与产品构建。普通文字/控件检查台挂真实共享 UI 组件、完整设计令牌与编译后的 Tailwind CSS；对照基线使用修改前保存的 `before-tokens.css` / `before-dist.css`。真实 ECharts 检查台用实际 EChart、真实主题常量、折线+渐变面积+柱图及 store 主题切换，读取活动实例 `getOption()`。
- **普通文字/控件前后对照**：`output/t5-contrast/audit.py` 对修复前/最终 CSS 各主题运行成功。下表为真实计算样式与祖先背景合成后的文字对比度（每主题 150 个检查节点；before 对被组透明度淡出的估算仅代表检查台基线）：

| 主题 | 修复前失败数 | 修复前最低 | 最终失败数 | 最终最低 |
| --- | --- | --- | --- | --- |
| xuanqing | 47 | 1.52 | 0 | 4.83 |
| haoyue | 60 | 1.37 | 0 | 5.12 |
| liujin | 32 | 1.59 | 0 | 4.70 |
| qinglan | 34 | 1.62 | 0 | 5.42 |

证据：`output/t5-contrast/evidence/{before,after}-audit.json`、`{before,after}-{xuanqing,haoyue,liujin,qinglan}.png`。检查台覆盖四级正文/辅助说明、SVG fill、占位符、禁用输入/选项/按钮/页签、各类 Banner/Tag/Badge/SeverityBadge、CodeBlock、DataTable、Modal/Tooltip 等。最终四主题 pageErrors=0。
- **最终令牌计算对比度**：普通底色 `bg-0…bg-4` 上，四主题 text-3 对比度范围为 7.52–5.06 / 5.81–5.04 / 7.25–5.10 / 8.69–5.05，text-4 为 7.00–4.71 / 5.40–4.68 / 6.68–4.70 / 8.17–4.75（最弱都在各自 `bg-4`，顺序 xuanqing/haoyue/liujin/qinglan）。真实软色底上最弱前景：cyan-400/cyan-soft 4.66、gold-500/gold-soft 4.95、gold-400/gold-soft 4.74、cinnabar-400/cinnabar-soft 4.70、ok/cyan-soft 4.61。强调实心底：主按钮默认 7.90 / 5.20 / 8.33 / 8.98，悬停 10.15 / 6.99 / 11.80 / 11.88，按压 4.67 / 8.44 / 4.66 / 4.91；危险按钮默认 4.83 / 5.31 / 4.70 / 5.42、悬停 9.70 / 7.17 / 9.79 / 11.05（顺序均 xuanqing/haoyue/liujin/qinglan）。
- **真实按钮交互最终态**：`audit_interactions.py` 用真实 Playwright hover、mouse.down/up、focus 测量四主题 × 五变体（primary/secondary/ghost/danger/outline-danger）× 三态共 60 个启用态，全部 ≥4.66；结果 `output/t5-contrast/evidence/after-interactions.json`。轮廓危险按钮 hover 的软色背景为半透明，按首个不透明祖先背景合成后为 8.23 / 5.71 / 8.70 / 8.75。禁用态由检查台静态计算值单独覆盖，不能把此交互结果外推到禁用按钮。
- **真实 ECharts 前后与切主题**：`audit_charts.py` 修复前/最终各主题实际 canvas=1、errors=0、连续真实 setTheme 后重新读取 option。轴与图例文本颜色同源，修改前→最终：xuanqing `rgb(110,129,153)→rgb(147,162,179)`、haoyue `rgb(92,111,134)→rgb(79,95,114)`、liujin `rgb(155,139,112)→rgb(168,154,130)`、qinglan `rgb(109,147,137)→rgb(153,180,173)`，与当次 CSS text-3 完全一致；最终轴/图例在卡片 `bg-1` 上分别 7.13 / 6.20 / 6.97 / 8.11。折线 cyan-500 四主题分别为 `rgb(47,182,217)` / `rgb(11,118,149)` / `rgb(219,166,62)` / `rgb(62,198,168)`，柱 gold-500 随主题为 `rgb(215,181,106)` / `rgb(112,77,18)` / `rgb(242,214,145)` / `rgb(217,196,128)`；无停留在默认玄青色的陈旧配色。说明：修复前轴/图例在卡片主底色上并非全部低于 4.5，不能把普通辅助文字失败数套到坐标轴上；本项证实共享变量、对比度余量及切换刷新，以及实际绘制兼容。证据：`output/t5-contrast/evidence/{before,after}-charts.json`、`{before,after}-chart-<theme>.png`。

### 33.5 未验证边界
- 这是组件检查台与真实图表/真实交互的浏览器取证，不是登录运行中 NDR、连真实 API/WebSocket 的全页逐路由 E2E；未对全产品每个页面、每种组合背景/字号缩放逐一截图或计算。页面级广泛覆盖来自令牌语义、源码全量类扫描、共享组件和全量单测；独立验收仍应在目标实机四主题巡览关键业务页。
- 仅在本机 Windows 的安装版 Chromium/Chrome Headless 实测；未测 Firefox/Safari/旧 WebView、系统高对比度强制色、打印模式。未完成所有响应式断点/字号缩放布局与图表多系列、多类型逐个视觉回归；八系列色及语义/软色组合由最终令牌计算测试保证，实际 ECharts 截图仅折线+渐变面积+柱图这一组合。禁用/占位符/表格/提示等由检查台实际计算，补充说明该检查台不是后端生产数据页面；基线交互未测，交互实跑只覆盖最终态启用 Button。
- 全量 108/823、typecheck、build 是本任务结束时的共享工作树快照，包含队友并行改动；构建 `dist` 为共享产物，最终 CSS 名称/大小仅供证据定位，不是版本发布或提交声明。TTS、四主题以外的功能及所有页面数据正确性不在本节范围；未提交、未改版本、未发布。

---
## 34. 2026-12-18 攻击链 3D 路径与大屏调查下钻（需求 7 / t3）

### 34.1 范围、实现与结果
- 本任务只改攻击链大屏及其新模块/样式/测试与本节文档，不提交、不改版本、不发布、不读凭据。无新增依赖，沿用纯函数透视投影 + SVG/DOM 的 3D 实现；共享工作树包含队友并行修改，以下仅声明本成员实施的变更和实跑证据，不作为独立验收结论。
- `pages/screen/attackChain3d.ts`：把节点按 Kill Chain 阶段分列，每列在带纵深的环上布局，未知阶段有防御性回退、节点键去重、排序稳定；提供相机旋转/俯仰夹紧、缩放/平移/复位、阶段门环、脊柱、路径矩形裁切、带方向的贝塞尔路径及中点。`AttackChainGraph3D.tsx` 用投影坐标和深度排序绘制动态路径；默认相机 `yaw -18° / pitch 22°`，视口数据属性及读屏标签可观测。
- 箭头和关系：每条合法边有方向箭头和透明加宽命中区（键盘 Enter/Space 可操作）；选中节点只亮起关联边，其余降为 dim；选中边显示独立详情浮层，可定位起点/终点或关闭，且相邻边不再错误保持 selected。无效端点、自环、空数据均防御。高风险样式由相邻节点的实际 `risk_score` 决定，未捏造风险分。
- 动态与降低动效：活动路径带虚线流转和沿路径移动的粒子（SVG animateMotion）；提供独立的“暂停动效/恢复动效”控制，系统 `prefers-reduced-motion` 或用户减少动效生效时停止动态粒子和 pulse，并禁用该暂停按钮且显式提示。暂停只影响动效，不改变选中关系或视角。

### 34.2 相机、滚轮与页面滚动契约
- 根数据标识保持 `attack-chain-graph`（role=group、tabIndex=0）、`attack-chain-viewport`、`attack-chain-canvas`、`attack-chain-node`（含 `data-node-key`）、`attack-chain-edge`、`attack-chain-edge-hit` 与既有 ViewportControls 前缀。新增 `attack-chain-camera-readout`、`attack-chain-motion-state`、`attack-chain-edge-group`、`attack-chain-edge-detail`、`attack-chain-edge-source/target/close`、`attack-chain-motion-toggle`、`attack-chain-wheel-mode` 便于回归。
- 左键拖拽（阈值 3 px）旋转；Shift+左键或右键拖拽平移；箭头旋转、Shift+箭头平移、+/-/=缩放、0/Escape 复位；控件内的键盘事件不重复触发画布快捷键。从控件/节点/边/浮层按下不启动拖拽。pointercancel 清除手势。
- 滚轮默认“滚轮翻页”，不 preventDefault、不缩放，由页面消费纵向滚动；显式切到“滚轮缩放”或 Ctrl/Meta+滚轮才阻止默认行为并缩放。根带 `data-zoom-pan-ignore` 与 wheel-ignore，拖动监听只排除自身可交互元素（已修复根属性导致拖拽永远失效的问题）。`.tj-screen-grid.tj-attack-chain-grid` 可纵向滚动，3D 舞台有稳定最小高度；样式继承四主题变量，新增 CSS 包含 reduced-motion 与窄视口规则。
- 同一事件范围（`scopeKey = incidentId|win`）数据刷新只更新节点/边，不清除相机；切换事件/时间窗才复位视角、滚轮模式、动效暂停与选中边。选中节点不重置镜头，选中边也不改动页面选中节点；页面阶段筛选保留。

### 34.3 调查与处置下钻
- `attackChainDrilldown.ts` 只使用节点真实返回的对象和证据，不猜测 ID 或 IP：ref_type/ref_id 映射告警 `/alerts/ID`、事件 `/events/ID?tab=attack-chain`、资产 `/assets/ID`、IOC 情报检索；evidence 中 incident_id(s)/alert_id(s)/asset_id(s) 接受正安全整数或数组（拒绝 0、负数、小数、超范围、前导零字符串），去重后生成链接；从标签及已知 IP 字段提取合法 IPv4/IPv6，生成当前全流量检索 `/search?q=ip:…`。键顺序和去重稳定。
- 页面节点证据区加入“调查与处置（N）” `attack-chain-drilldown`，逐条渲染真实上下文链接（`attack-chain-drill-link` 与 data-kind），并保留四个流程入口：告警中心、事件工作台、资产中心、全流量检索（`attack-chain-workbench-link`）。无对象/IP 时显示空态，不生成假链接。
- 既有节点证据、原关联对象与时间/证据字段保留。选中节点后，范围测试验证自动选中第一节点可定位告警 #5、事件 #31、资产 #6、IP 全流量；点击另一节点切换证据为资产 #8 与同一真实 IP 的检索，镜头 yaw 不变。没有编造告警/事件详情接口字段或新增后端接口。

### 34.4 本成员新增/更新测试与实跑
- `attackChain3d.test.ts`（6 例）：空节点、阶段/排序/去重、纵深环、阶段门环/轴、路径裁切、贝塞尔方向和中点、相机归一与 dirty。
- `attackChainDrilldown.test.ts`（6 例）：各类 ref、正安全整数与非法/重复 evidence、IP/IPv6 提取、编码路由、无上下文空集、四工作台入口。
- `AttackChainGraph3D.test.tsx`（10 例）：投影/箭头/ARIA；选节点与选边；详情/端点/关闭/键盘；阶段过滤；滚轮默认不拦截/显式或 Ctrl/Meta 缩放；指针旋转/平移/阈值/取消；命中节点与边不拖拽；键盘；同 scope 保相机、scope 变更复位；减少动效与暂停/恢复；空/无效边/自环。过程中发现并修复上述拖拽守卫及选边高亮两处缺陷，修复后整文件复跑通过。
- `AttackChainPage.integration.test.tsx`（2 例）：真实页面 + QueryClient/MemoryRouter，mock 事件列表/链/时间线，验证 3D 路径挂载、自动选节点、证据链接 href、四流程入口；点击另一节点切证据且不改变相机。既有 `AttackChainPage.mitre.test.tsx`（5 例）保持通过。
- 命令均在 `src/frontend` 执行；以下是最终改动后的本成员实跑结果，不是预填或跨任务合计。

| 命令（workdir `src/frontend`） | 实跑结果 |
| --- | --- |
| `npm run typecheck` | exit 0，tsc --noEmit 无错误 |
| `npx vitest run src/pages/screen/AttackChainPage.integration.test.tsx src/pages/screen/AttackChainGraph3D.test.tsx src/pages/screen/attackChain3d.test.ts src/pages/screen/attackChainDrilldown.test.ts src/pages/screen/AttackChainPage.mitre.test.tsx --reporter=dot` | exit 0，5 个文件 / 29 个用例通过，7.06s；stderr 仅新增页用例的 React Router Future Flag 提示 |
| `npm test -- --reporter=dot` | exit 0，112 个文件 / 847 个用例通过，76.32s；stderr 为共享工作树既有的 Router Future Flag/act 等警告 |
| `npm run build` | exit 0，Vite 构建成功，25.08s；共享 dist 中 AttackChainPage 分包 52.54 kB / gzip 16.30 kB（产物名含哈希，仅定位当次构建，不作性能或发布声明） |

### 34.5 本成员改动的文件
- 更新：`src/frontend/src/pages/screen/AttackChainPage.tsx`（接入 3D 图并删旧 2D 布局/GraphView、加入真实下钻）、`src/docs/UI_QA.md`（本节；保留队友并发追加的 §33）。
- 新增：`src/frontend/src/pages/screen/AttackChainGraph3D.tsx`、`attackChain3d.ts`、`attackChainDrilldown.ts`、`attackChain3d.css`、`attackChain3d.test.ts`、`attackChainDrilldown.test.ts`、`AttackChainGraph3D.test.tsx`、`AttackChainPage.integration.test.tsx`（均位于上述 pages/screen 目录）。无新增依赖、无提交、无版本/发布变更。

### 34.6 未验证边界与后续独立验收
- 未做真实 Chromium/Edge 登录页面、E2E、截图或性能采样。当前为 jsdom/React Testing Library 的合成 Pointer/Wheel/Keyboard 事件与 mock API；真实浏览器中的 pointer capture、触摸板手势、滚轮翻页手感、卡片重叠/标签截断、多节点大图的帧率/CPU/内存、3D 清晰度、四主题与 1920×1080/1440×900/移动宽度视觉可读性仍须独立走查。动画用 SVG animateMotion，jsdom 只核对节点存在/移除和 ARIA，不证明真实运动轨迹或浏览器合成性能。
- `scopeKey` 的页面集成当前覆盖节点选择保持 yaw；组件测试覆盖同 scope 保留和 scope 改变复位。没有连接运行中后端检查真实攻击链字段的多样形态、权限/401/重试、真实路由落地后告警/事件/资产页面是否消费深链参数；链接仅依据返回的 ref/evidence 构造。缺失或非正安全整数的 evidence ID 会被忽略，若真实后端使用其他字段形态需提供真实响应再评估。
- 全量 112/847 与 build 是共享工作树结束时的快照，含队友并行改动，后续集成需独立复跑；不构成需求 7 或发布验收通过结论。

### 34.7 跨大屏调查入口补齐（同一 t3 最终增量，追加覆盖 34.1/34.5 的早期范围与文件清单）
- 仅补做既有大屏页面的下钻接线，未改后端或新增依赖。总览原有告警明细、事件明细、资产详情、告警分类/严重级/来源、四流程入口保留；发现总览“告警类型”已导航到 `/alerts?alert_type=…`，但告警中心的 URL 白名单缺少该键导致筛选丢失。现 `pages/alerts/AlertsPage.tsx` 将 `alert_type` 纳入 URL 默认过滤器并传给列表 API，兼容既有筛选流程；告警中心其余查询与布局未改。
- `pages/screen/TopologyPage.tsx`：节点详情新增“检索相关告警 / 检索相关事件 / 按 IP 检索资产”，关系详情新增“按 IP 查告警 / 按 IP 查事件”；分别导航到 `/alerts?q=IP`、`/events?q=IP`、`/assets?q=IP`。这些是服务端全文检索入口，不冒充按 ID 精确关联；既有按真实 asset ID 的资产档案、涉警关系与全流量检索保留。`drillSearchTarget` 统一对查询值编码。
- `pages/screen/GeoPage.tsx`：选中点位详情新增“相关告警 / 相关事件 / 相关资产”三个查询入口（同上 q 路由），保留原有全流量检索、GeoIP 中文国名/城市原文/坐标与 ASN 信息；弧线/实时攻击流仍打开既有 GeoAttackDetail 查当前时间窗的 flow/alert/incident 实际记录。
- 攻击链仍只使用返回的 ref/evidence ID 生成精确告警、事件、资产与 IOC 深链，IP 走全流量检索；本次没有编造总览/拓扑/地理未返回的 incident/alert ID。总览原有深链未重写，告警中心/事件工作台/资产中心是常规工作台页，不是大屏右栏。

#### 增量测试与最终实跑
- 更新 `TopologyPage.test.tsx`：新增 2 例，对真实路由断言节点三种入口、关系两种入口的路径与 URL 编码；更新 `GeoPage.runtime.test.tsx`：新增 1 例，断言点位三种入口的路径与编码；新增 `pages/alerts/AlertsPage.deepLink.test.ts`：1 例断言告警类型/严重级/状态能进入列表参数且 `alert_type` 不再被丢弃。
- workdir `src/frontend`：`npm run typecheck` exit 0；`npx vitest run src/pages/screen/TopologyPage.test.tsx src/pages/screen/GeoPage.runtime.test.tsx src/pages/alerts/AlertsPage.deepLink.test.ts --reporter=dot` exit 0，3 文件 / 33 例通过（14.23s）；`npm test -- --reporter=dot` exit 0，113 文件 / 851 例通过（71.84s）；`npm run build` exit 0（22.84s，共享 dist 的 TopologyPage 58.95 kB、GeoPage 118.58 kB、AlertsPage 16.10 kB、AttackChainPage 52.54 kB，仅本机构建定位，不代表生产性能）。
- 同一 t3 的最终范围更新为：修改 `AttackChainPage.tsx`、`TopologyPage.tsx`、`GeoPage.tsx`、`pages/alerts/AlertsPage.tsx`、`src/docs/UI_QA.md`；新增 §34.5 所列 8 个攻击链 3D 文件及上述 `AlertsPage.deepLink.test.ts`；另在自建 `TopologyPage.test.tsx`、`GeoPage.runtime.test.tsx` 追加用例。未改版本、未提交、未发布。
- 边界：仍为 jsdom/合成事件的 mock 测试而非真实浏览器 E2E；未登录真实后端确认告警/事件工作台完整页面对 q 参数的服务端结果，也未验证查询结果确实只含目标对象（这里只声明全文检索入口）。`alert_type` 的增量有纯参数测试，未做完整 AlertsPage 渲染与四主题/多视口走查；独立验收需携带真实特征类型数据、告警/事件/资产与全流量查询结果确认语义和落地效果。

## 35. 2026-12-18 TTS 服务配置与语音播报回退前端（需求 11 / t12）

### 35.1 范围与实现
- 范围：仅前端配置、播报路由与回退、测试和本节 UI_QA；未修改后端契约、版本、发布或部署。默认仍使用浏览器本地语音，外部 TTS 是管理员可选启用项；未启用时不发外部合成请求。
- 新增 `src/frontend/src/api/ops/tts.ts`（读取/保存/恢复配置、可用性、探测、合成、测试的类型化客户端）、`src/frontend/src/lib/ttsService.ts`（草稿/校验/请求体/凭据与降级说明纯函数）、`src/frontend/src/lib/ttsOutput.ts`（音频、浏览器朗读、文字回退与取消输出）和 `src/frontend/src/components/ops/TtsServiceSettings.tsx`（外部 TTS 设置/状态/探测/测试）。
- `src/frontend/src/pages/notifications/BroadcastsTab.tsx` 的“语音播报设置”改为“本地语音 / 外部 TTS 服务”两页签；本地页保留既有音色、语速、音量、自动播报与试听偏好，外部配置只在切到外部页签后读取。
- 外部配置支持 OpenAI 兼容与 Azure Speech 的既有契约字段（HTTPS 服务地址、模型/音色、语速、超时、音频格式、回退策略）；扩展参数仅 OpenAI，可空或为 JSON 对象，限 24 项及允许的标量值，拒绝保留的合成参数与密钥类字段。切换供应商清理不适用的额外参数和内存中的输入密钥，不沿用另一种供应商的模型或格式。可用性读取失败不当作外部服务就绪，队列界面明确标注暂时沿用本地语音。

### 35.2 凭据只写不读与错误显示
- API Key 仅保留在新组件受控的密码输入和提交中的局部状态；公开配置查询、成功保存/恢复/卸载后清空输入，不用 localStorage/sessionStorage 或查询缓存保存明文。服务端只回 `api_key_configured`/`credential_status` 类状态，界面仅显示“已配置/未配置/已保存，写入新值将替换”等，不回显掩码值或密钥。编辑其他字段留空密钥时省略 `api_key`，同供应商同地址沿用服务端已有凭据；切换供应商或改地址要求重新输入。
- 客户端按契约校验后再提交；422 等错误保留可编辑草稿并按字段提示，不把写失败显示成已保存。管理员才可保存/重置/测试；无权限时只读可用性/状态。复位调用重置接口回服务端本地默认并清空草稿和输入。
- 连通探测与合成测试是两个明确的显式操作：前者只探测可用性与安全出站原因，不冒充合成；后者调用实际测试合成并报告字节数/音频格式，随后由真实浏览器尝试播放音频并说明是否请求播放。没有真实凭据或真实服务可达性时不得宣称连通、合成成功或扬声器已发声。

### 35.3 播报路由、取消与诚实回退
- 开启自动语音且未静音时，服务端可用性表明外部 TTS 已就绪才发送当前播报文本；响应只认 `mode=external`、`synthesized=true`、`fallback=false` 且音频类型/非空合法 base64 等完整条件，才创建音频数据 URL 播放。不合法音频响应报明确错误，不伪造已播报。
- `mode=text` 或外部不可用降级为文字提示：展示服务端原因，不创建音频/不朗读，不自动标记已播报；由用户手动标记，且不记录自动语音时长。`mode=local` 且带有效本地指令时用浏览器朗读服务端返回的本地指令文本，并按既有本地偏好调整语速、音调和音量；外部已配置但回退本地时显示服务端原因，只有朗读正常结束才确认播报。
- 手动再次播报、停止、关闭设置、静音或卸载会先停止上一段音频/朗读并使旧请求失效；合成请求晚到不会播放或重复确认。正常结束仅确认一次，保留有限的正时长。浏览器阻止自动播放、音频无法解码、语音不可用等均有独立失败提示，不把“请求播放”当作“已成功播出”。

### 35.4 回归测试与最终实跑
- 新增 `src/frontend/src/lib/ttsService.test.ts`（41 例）：默认与公开草稿、脱敏状态、供应商字段/格式/URL/额外参数/凭据校验、地址与供应商变更凭据要求、脏状态、降级/就绪说明、合成成功判定与原因映射。
- 新增 `src/frontend/src/lib/ttsOutput.test.ts`（27 例）：合法音频 URL、伪造/不完整响应、音频错误/同步异常/取消乱序、浏览器朗读的回退/完成/错误与停止。
- 新增 `src/frontend/src/components/ops/TtsServiceSettings.test.tsx`（7 例）：本地默认不请求外部配置、外部页加载脱敏状态、各供应商/字段校验、保存/复位与密钥仅写、失败保留草稿、管理员/只读权限及测试/探测显式反馈。
- 新增 `src/frontend/src/pages/notifications/BroadcastsTab.tts.test.tsx`（5 例，真实广播页 + QueryClient 的集成测试）：静默不合成；开启后外部音频仅合成一次并随正常结束确认一次；文字回退只告警、不确认/不自动重播，手动确认无自动时长；本地回退按指令与紧急倍率朗读；挂起合成晚到失效、停止与再次播报隔离；模态打开默认本地、外部页签懒加载且切回卸载密码输入。测试使用非真实测试字符串，没有访问真实 TTS 服务。
- 命令均在本任务 `src/frontend` 工作目录执行；下表是当前工作树的实跑结果，不把其他成员的全量数字或前次中间失败计入通过。

| 命令 | 本成员实跑结果 |
| --- | --- |
| `npm.cmd run typecheck` | exit 0，`tsc --noEmit` 无错误（最终版本） |
| `npm.cmd test -- src/lib/tts.test.ts src/lib/ttsService.test.ts src/lib/ttsOutput.test.ts src/components/ops/TtsServiceSettings.test.tsx src/pages/notifications/BroadcastsTab.tts.test.tsx` | exit 0，5 个文件 / 90 例通过，8.34s |
| `npm.cmd test` | exit 0，117 个文件 / 931 例通过，68.94s；stderr 仅共享工作树既有的 React Router Future Flag 等提示 |
| `npm.cmd run build` | exit 0，Vite 24.45s；最终样式产物 `dist/assets/index-dVDFa-JJ.css` 105637 字节，主入口 `index-7yqNN_sa.js`。为共享 dist 的当前构建，不构成发布声明 |
| `$env:PYTHONDONTWRITEBYTECODE="1"; python output/t12-browser/audit.py` | exit 0，真实 Chrome 无头流程 17/17 检查通过，pageErrors/consoleErrors 均为空；用最终生产 CSS 与当前实际组件打包 |

### 35.5 真实浏览器取证与未验证边界
- 入口为 `output/t12-browser/harness.tsx` 构建后挂载的真实 `BroadcastsTab`/Toaster/共享 UI，在 Windows 已安装 Chrome 1440×1180 下由 Playwright 真实鼠标键盘操作 Radix 模态/页签/表单。浏览器侧只注入夹具网络响应：非真实已配置的公开状态、用于测试的合成静音 WAV、合成成功/探测失败原因等，无真实密钥、真实上游、生产历史或真实采集音频。该夹具用于验证前端展示与请求边界，不是后端/供应商的真实联调。
- 最终证据 `output/t12-browser/evidence/browser-evidence.json` 及同目录五张截图（`01-local-default.png`、`02-external-masked.png`、`03-external-saved.png`、`04-probe-failed.png`、`05-test-result.png`）；已查看最终测试结果截图，真实暗色主题模态中已配置/保存状态、空密码框、探测原因与测试文案可读。浏览器夹具的外部可用性已配置，因此本地页显示“已选择外部 TTS 服务、本页签只配置本地回退偏好”的提示；没有任何外部配置时的本地默认提示由 jsdom 组件/页面集成测试覆盖，不混称同一夹具。
- 实测：初始打开为 active 本地页签且不 GET 配置；静音/仅打开设置不合成；切外部才读取配置，密码框为空且状态已配置，输入的非真实测试串只存在密码控件且页面文本、DOM、本地/会话存储、React Query 缓存中均不出现；显式保存只发一次 PATCH，字段仅为公开配置及输入密钥，随后输入清空、显示已保存脱敏状态；真实点击探测显示失败原因与 `outbound_blocked`，不显示成功；真实点击测试仅呈现“已请求浏览器播放音频”、供应商/格式/合成字节数与发声条件，无自动合成或自动确认。
- 未验证边界：未登录真实后端或访问真实外部 TTS/Azure 服务；真实网络出站、服务端加密存储/审计、配额、延迟与跨域音频来源依赖后端与真实供应商联调；无头夹具的合法 WAV 只验证音频加载/播放 API 请求链，不保证物理扬声器实际发声，也未验证不同操作系统/浏览器的语音列表、自动播放策略、可解码格式或实际音质。未做 Azure 实时服务、完整生产路由 E2E、多浏览器/移动视口或真实用户会话长时间压力；全量与构建是含并发队友改动的快照，需独立验收。无提交、无版本变更、无发布、无凭据读取。

---
## 36. 2026-12-18 后端快照新鲜度可见标识与多视口响应式修复（F26-01 / F26-02 / t28）

### 36.1 范围与结论口径
- 本任务仅修改 `src/frontend/src/**` 与本节 `src/docs/UI_QA.md`；只读核对后端 `dashboards` 响应字段，未改后端、依赖、版本，未提交、未发布、未读凭据。以下仅是本成员改动的 jsdom/静态 CSS/构建证据，不是真机或独立验收结论；复用共享工作树的队友改动不认领。
- 目标来自 t26 真机只读验收：F26-01 陈旧/降级快照被客户端更新时间掩盖；F26-02 390×844 与 1024 宽度 KPI 截断、按钮右裁、Geo 实时流遮球、Topology 3D 场景首屏只见头部。

### 36.2 F26-01：只以后端生成时间为准的新鲜度标识
- 新增 `pages/screen/backendFreshness.ts`：`deriveBackendFreshness(sources, now)` 读取可选 `generated_at / snapshot_stale / snapshot_age_ms / computing / degraded / window_start / window_end`（窗口回退 `start/end`）。多个响应用最早的有效 `generated_at` 与同一最旧快照的窗口；`snapshot_age_ms` 取最大并与 `now - generatedAt`（非负 elapsed）取较大值，校验非法/未来负年龄。没有任何有效 `generated_at` 返回 `null`，绝不拿 React Query 的 `dataUpdatedAt` 冒充后端生成时间。`formatFreshnessAge` 区分秒、分秒、时/分、天/时；`backendFreshnessState` 优先级 stale > computing > degraded > fresh。`types/screen.ts` 的 `DashboardMeta` 增可选 `snapshot_stale / snapshot_age_ms / computing`。
- 新增 `pages/screen/components/BackendFreshness.tsx`：有后端生成时间时展示“后端生成 绝对时间 · 距今 N”和状态；`data-testid="backend-freshness"` 携带 `data-state / data-stale / data-degraded / data-error / data-generated-at / data-age-ms`。stale 显示“数据陈旧 · 后台重建中”及醒目但克制的警示样式，computing 显示“数据重建中”，degraded 显示“降级数据”，否则“后端数据”；用 `<details>` 可展开生成时间来源、stale/后台重建、computing 占位、degraded、刷新失败和计算窗口说明，并随当前时间更新年龄。没有 `generated_at` 的旧响应/其它页继续回退原 `ScreenFreshness`，不伪造字段。
- 四页接入：`TopologyPage.tsx`、`GeoPage.tsx`、`OverviewPage.tsx`、`AttackChainPage.tsx` 的头部分别用本页真实查询 sources 替换客户端新鲜度来源（成功后端时间时不再同时显示旧的 `screen-freshness` 误导）；Overview 用 overview+traffic 两来源，AttackChain 用 index 与当前 chain，Geo 以 `degraded` 字段参与；查询错误、加载状态作为补充标记传入，不把旧成功快照当新数据。
- `GeoPage.tsx` 页脚仍保留本页数据窗口/生成时间，新增以后端时间戳与 `deriveBackendFreshness` 计算的“后端生成 … · 状态 · 数据年龄 …”，stale 用警示样式且不再称“生成于刚刚”。后端 `degraded=true` 时显示金色降级徽标与明确提示（实际 `unmatched_public` 数量则仍如实列出）；非后端降级但存在未匹配公网 IP 时保留原局部提示，不双重显示。Geo 原生真实 3D 拖拽、点/弧详情和实时流逻辑未被替换。

### 36.3 F26-02：窄屏重排与单滚动面（桌面规则不动）
- 新增 `useNarrowViewport.ts`：`(max-width: 1279px)` matchMedia 订阅（支持 addEventListener 或旧 addListener），无 matchMedia 环境默认宽屏。新增 `pages/screen/screenF26.css` 由 `layouts/ScreenLayout.tsx` 在既有样式后引入；所有新响应式规则限定在 `@media (max-width: 1279px) / (max-width: 1100px) / (max-width: 640px)` 与 reduced-motion，不改变 1920 桌面基线。
- `components/ScreenUI.tsx` 只在既有标题、面板头、KPI 结构上添加稳定类名（`tj-screen-header-row/main/title/desc/actions`、`tj-screen-panel-header/heading/actions`、`tj-screen-kpi-label/icon/value-row/value/unit/sub` 等），原 Tailwind 布局、data-testid、aria 保留；`layouts/ScreenLayout.tsx` 仅新增该 CSS 引入，未在本次重写壳层。
- 头部/面板：≤1279 头部 `height:auto; flex-wrap:wrap`，主标题区可换行，长描述在该断点收起，操作区/面板操作可换行且 `min-width:0; max-width:100%`；≤1100 壳层头部自动高、导航占独立整行并可横向滚动、操作区可换行，避免按钮挤出右缘。表格/图表/拓扑原内容仍由其页面负责。
- 总览：KPI 行在 JSX 为 2 列（`grid-cols-2 sm:grid-cols-3 xl:grid-cols-6`）；≤640 标签/值/单位/说明均允许换行、取消省略裁切（值允许 `overflow-wrap:anywhere`，23px 数字仍保层级），KPI 行/软提示不被截断。≤1279 总览页面根 `tj-overview-page` 提供单一纵向滚动，内部主栅格/列取消额外内滚和裁切；桌面 `xl:grid-cols-6` 不变。
- Geo：`useNarrowViewport` 在窄屏默认收起实时攻击流、场景焦点卡、点位详情，地图本身不被浮层遮住且仍可拖/缩放；顶部紧凑开关（`geo-stream-toggle / geo-focus-toggle / geo-point-toggle`，含 `aria-expanded/aria-controls`、明确文案）显式展开，选中点位时自动展开点位卡并在关闭后收起；宽屏无开关、保持原布局。点位详情卡限高可滚动；窄屏地图保留最小高度（≤640 约 430px）；≤1279 页面根高度安排为可纵向滚动。Geo 的聚焦弧开关仅在真实有焦点弧时出现，不伪造数据。
- Topology：保留既有 3D 相机、节点/关系选中与筛选；`tj-topology-graph-host` 在窄屏有保底高度（约 360px，≤640 约 340px），确保顶部说明后 3D 场景进入首屏。图例/关系筛选不把页面撑出横向裁切（辅助长提示在窄屏收起、横向筛选条自身可滚），3D 读数和控件保留。AttackChain/GIS 既有 3D 布局、四主题样式和 reduced-motion 约定未被本任务改变。

### 36.4 新增/更新测试与实跑结果
- 新增 `pages/screen/backendFreshness.test.tsx`（7 例）：无/非法 generated_at → null；多来源取最早时间与对应窗口、最大 age、stale/computing/degraded 合并；状态优先级；window_start/end 回退；年龄格式；组件 stale 绝对后端时间与年龄/说明、computing+degraded+error 标记、fresh 切换、无 generated_at 回退旧 `ScreenFreshness`。组件用 fake timers 固定 `now`。
- 新增 `pages/screen/screenF26.test.ts`（7 例）：读取真实 `screenF26.css` 与 `ScreenLayout.tsx`，核对引入顺序/断点存在、1279 头部与操作区换行、总览单滚动面、640 KPI 不截断与 23px、1100 壳层导航整行横向滚、Geo 点卡限高滚动/地图最小高度、拓扑描述收起与提示隐藏、reduced-motion 规则仍在。只证明静态样式契约，像素溢出由真实浏览器验收。
- 更新 `GeoPage.runtime.test.tsx`（本文件 17 例）：在 Jest/jsdom mock 窄屏 matchMedia 后断言 Geo 默认折叠与显式展开、点 marker 自动展开点卡且相机不动、宽屏无开关；stale 后端 generated_at 的 header/footer data-state、绝对时间、age、警示和 refetch 转 fresh；degraded+unmatched_public 提示与徽标。
- 更新 `TopologyPage.test.tsx`（本文件 22 例）：末尾追加 2 例核对后端 stale header、无旧 `screen-freshness`、3D 场景仍挂载、窄屏 host 保底高度/说明/图例/横向筛选规则。更新 `OverviewPage.robustness.test.tsx`（5 例）确认双来源最旧时间/状态、KPI 2/3/6 列与总览页面结构；更新 `AttackChainPage.integration.test.tsx`（3 例）确认后端 stale header 且无旧来源。
- 最终修改后在本机 Windows、workdir `src/frontend` 实跑：

| 命令（workdir `src/frontend`） | 退出码与实跑结果 |
| --- | --- |
| `npm run typecheck` | exit 0，`tsc --noEmit` 无错误 |
| `npx vitest run src/pages/screen/backendFreshness.test.tsx src/pages/screen/screenF26.test.ts src/pages/screen/GeoPage.runtime.test.tsx src/pages/screen/TopologyPage.test.tsx src/pages/screen/OverviewPage.robustness.test.tsx src/pages/screen/AttackChainPage.integration.test.tsx --reporter=dot` | exit 0，6 文件 / 61 例通过，7.98s（含共享工作树既有 React Router Future Flag 提示） |
| `npm test -- --reporter=dot` | exit 0，119 个文件 / 954 例通过，27.71s；stderr 为共享工作树既有 Router Future Flag 等提示，无失败/跳过记录 |
| `npm run build` | exit 0，Vite 10.09s 构建成功；仅作当前共享树构建证据。产物含 OverviewPage / GeoPage / TopologyPage / AttackChainPage 分包，不代表版本发布或真机性能 |
| `git diff --check` | exit 0，无空白错误；本任务未改版本/提交/发布；零 pyc 核对见交付消息 |

### 36.5 本任务文件清单
- 新增：`src/frontend/src/pages/screen/backendFreshness.ts`、`backendFreshness.test.tsx`、`components/BackendFreshness.tsx`、`useNarrowViewport.ts`、`screenF26.css`、`screenF26.test.ts`。
- 修改：`src/frontend/src/types/screen.ts`（可选快照新鲜度字段）、`src/frontend/src/layouts/ScreenLayout.tsx`（仅样式引入）、`src/frontend/src/pages/screen/components/ScreenUI.tsx`（响应式类名）、`OverviewPage.tsx`、`TopologyPage.tsx`、`GeoPage.tsx`、`AttackChainPage.tsx`；以及 `GeoPage.runtime.test.tsx`、`TopologyPage.test.tsx`、`OverviewPage.robustness.test.tsx`、`AttackChainPage.integration.test.tsx`、`src/docs/UI_QA.md`。该清单只声明本成员 t28 的改动，不把同文件内队友先前修改算入。

### 36.6 未验证边界
- 未运行真实 Chromium/Edge、未在 390×844、1024×768、1920×1080 实际截图或测量 scrollWidth/boundingClientRect；jsdom 不执行媒体查询布局，静态 CSS 用例不是视觉通过证明。真实触摸/软键盘、字体差异、hover/focus、滚动惯性、四主题逐屏与长内容截断需 qa-real 在真实后端和浏览器复验。
- F26-01 的展示使用后端响应字段/测试夹具模拟的 stale、computing、degraded、generated_at、snapshot_age_ms；本任务未连接运行中的后端或真实数据库验证各页实际字段与快照年龄，也未声称后端重建/调度问题已由前端解决。缺字段的真实响应会回退原逻辑而非报错。
- 全量/构建是共享工作树快照，可能含同时进行的队友改动；未做性能/内存/AE11Y 全矩阵，没有改后端/版本，也没有提交或发布。独立验收须以真机与更大视口验证为准。

---
## 37. 2026-12-18 地理态势双视角：3D 动态地球 + 平面世界地图（t30）

### 37.1 范围与交互
- 仅改地理态势页、样式与测试/文档；3D 地球和平面世界地图由**同一份 GeoIP 响应**驱动：共用落点、攻击弧线、中文国家名（城市保留 GeoIP 原文）、GeoAttackDetail、实时流、国家排行、时间窗、刷新/失效收敛、后端快照新鲜度与降级提示，不新增依赖或外网底图请求。
- 地图面板上方提供 `geoview-toggle` 切换组（`aria-label="地图视角切换"`），`geoview-globe` / `geoview-flat` 是带 `aria-pressed` 的按钮；默认 3D 地球。`view=globe|flat` 写入 URL 查询参数，缺省/非法值回退 `globe`；切换只替换 `view`，保留 `window`、`scope` 等其他参数。视角不在 geo 查询 key 中，切换不重复发请求；直接打开 `view=flat` 也进入平面地图。
- 平面世界地图为纯 SVG：采用既有 `worldMap.ts` 的 `WORLD_LAND_PATH` / `WORLD_GRATICULE`，`viewBox="0 0 1000 420"` 等距圆柱投影，绘制陆地、经纬网、落点、带方向箭头与流量粒子的攻击弧线；威胁分级、排序/过滤和 `geoArcs.ts` 共用。3D 球面投影、大圆弧线及拖拽守卫保持原实现。
- 平面图可用鼠标/触控拖拽平移；滚轮或 Ctrl+滚轮缩放，`+`/`-`/`0` 与按钮缩放/复位，`Escape` 复位；方向键平移，`Shift` 加持方向键加大平移步长；点击国家排行聚焦该落点。相机与 3D 地球相机分开保存：切换视角不丢各自相机与已选点/弧详情；实时刷新保持当前视角的相机和选择；时间窗切换会复位平面相机并清选择，3D 相机沿用既有窗口重置行为。
- 实体落点、攻击弧及控件上的拖拽不会误触发平移；平面与地球均遵循减少动效（不渲染飞线粒子）、暂停/恢复自动轮播（聚焦后暂停、恢复轮播）与共享的查询暂停语义。主题颜色来自现有 `--tj-*` 变量；窄屏保留地图最小高度 450px 与可折叠覆盖层。既有 `geo-map`、`geo-viewport`、`geo-marker-*`、`geo-arc-*`、`geo-point-detail`、`geo-attack-detail`、`geo-attack-stream`、`geo-campaign-ranking`、`geo-viewport-*` 等契约保留。

### 37.2 本任务文件
- 修改：`src/frontend/src/pages/screen/GeoPage.tsx`（视角切换、URL 同步、平面底图/相机/交互、共享详情与说明）、`src/frontend/src/pages/screen/screen.css`（视角切换条、平面地图、活动/焦点、响应式与 reduced-motion 规则）、`src/frontend/src/pages/screen/GeoPage.runtime.test.tsx`、`src/docs/UI_QA.md`。
- 新增：`src/frontend/src/pages/screen/geoFlat.ts`（等距圆柱投影/相机/弧线纯函数）、`src/frontend/src/pages/screen/geoFlat.test.ts`。未改后端、API 类型、既有投影库、版本或依赖。

### 37.3 自动化验证（本机 Windows，workdir `src/frontend`）
- `geoFlat.test.ts`：覆盖平面投影/可见性、相机平移缩放与聚焦复位、变换矩阵、世界底图与经纬网、弧线控制点与方向以及边界输入；`GeoPage.runtime.test.tsx` 本任务追加 6 例，覆盖默认/切换/URL 回退/参数保留与不重复请求、平面底图与详情同源/中文国名+原文城市、平面拖拽/缩放/键盘/复位、国家聚焦与刷新保持/切视角保留选择、时间窗清选择并复位、CSS 契约；该文件合计 23 例通过。
- `npm test -- src/pages/screen --reporter=dot`：exit 0，32 个文件 / 249 例通过（14.81s）。
- 全量 `npm test -- --reporter=dot`：exit 0，120 个文件 / 966 例通过（38.69s），stderr 为共享工作树既有 Router Future Flag 等提示。
- `npm run build`：exit 0，Vite 18.28s 构建成功；GeoPage 分包 `dist/assets/GeoPage-7j4k5--w.js` 约 129.32 kB（gzip 47.34 kB）。仅为当前共享工作树构建结果，不代表发布或性能/真机验收。
- `npm run typecheck`：exit 0；`git diff --check`：exit 0（无空白错误）。本任务未提交、未改版本、未发布，零 pyc。
- 交付前在项目根按任务口径复跑 `npm --prefix src/frontend run typecheck`、`npm --prefix src/frontend test -- src/pages/screen --reporter=dot`、`npm --prefix src/frontend test -- --reporter=dot`、`npm --prefix src/frontend run build`：退出码依次为 0/0/0/0；定向 32 文件 249 例（14.99s）、全量 120 文件 966 例（39.76s）、构建 18.66s。

### 37.4 未验证边界
- 自动化是 jsdom + mock API 与合成 pointer/wheel/keyboard 事件，没有真实 Chromium/Edge 渲染或截图；未实测 390×844、1024×768、1920×1080 下平面底图、切换条和浮层是否遮挡/截断，也未逐主题做对比度/视觉验收或全键盘/读屏审计。
- 未连接真实后端做视角切换期间持续 WebSocket/轮询/暂停/1H 时间窗联调，也未测大量落点/弧线的帧率、内存或移动端触控惯性。平面世界地图只是离线概览（既有简化陆地多边形），不用于测绘边界或证明 GeoIP 完整；真实浏览器与四主题验收留待独立复验。
- 验证结果来自共享工作树快照，可能含队友同时改动；本任务只声明上述页面/样式/测试/文档范围。

---
## 38. 2026-12-18 F35 小屏回归修复：攻击链高度 / 滚轮滚动 / Geo 排行与地图 / computing 占位（t36）

### 38.1 范围与结构约束
- 按真机反馈逐项处理 F35-01..05。只改前端源码、相关测试与本 QA；不改后端、API、版本、依赖，不提交、不发布。保留 1920×1080 原布局、四主题变量、既有 data-testid / aria、实时查询 key、暂停/时间窗、双视角切换与 t28 的后端快照新鲜度。
- ≤1279px 采用**页面根容器单一纵向滚动面**：Grid 只做正常文档流排布，不再以 `minmax(260px,auto)` 固定行电压低列内子项；三列各自跨满单列并恢复明确面板高度。宽屏 xl 多列规则不动。

### 38.2 五项修复
- **F35-01 攻击链图坍缩/重叠**：≤1279 的 `.tj-attack-chain-page` 自身 `overflow-y:auto`；攻击链 Grid `flex:none;height:auto;overflow-y:visible;grid-auto-rows:auto`，三个直属列 `grid-column:1/-1`，事件、图、证据、时间线在正常文档流逐个出现。`attack-chain-incident-panel` 高度 `clamp(340px,40vh,460px)`，`attack-chain-graph-panel` `clamp(480px,62vh,600px)`，证据 `clamp(360px,44vh,500px)`，时间线 `clamp(280px,34vh,420px)`，全部 `flex:none;min-height:0`；图内部 `tj-ac-3d` 不被父级压缩。
- **F35-02 总览滚轮被大屏缩放截胡**：`ScreenLayout.tsx` 新增导出纯函数 `canScrollWheelTarget(target,deltaY,boundary)`，从事件目标沿父层到缩放边界（含）查找真正的可纵向滚动元素（计算 `overflow-y` 为 auto/scroll、`scrollHeight > clientHeight + 1`，且朝本次滚轮方向仍有滚动空间）。全局 wheel 监听在忽略守卫与有效 delta 之后、`preventDefault` 之前检查：存在可滚目标则直接 return，让浏览器原生滚动；无可滚余量才执行大屏缩放。保持 `data-zoom-pan-ignore`、Ctrl/缩放按钮与桌面整屏扫轮缩放。
- **F35-03 1280/1024/768/390 Geo 排行与未知位重叠**：≤1279 的 Geo 根与 Grid 同样改为单一根滚动面，地图面板 body/map `flex:none`；右侧栏 `.tj-geo-side` 的子面板 `flex:none`，国家排行给固定可用高度 `clamp(280px,44vh,420px)` 并取消旧 max-height 压缩，实时流/排行/未知位顺序纵向排列，不再由 flex 压进彼此区域。
- **F35-04 窄屏 Geo 地图只剩约 99–242px**：不靠增大像素硬撑，而是取消 Grid 260px 行限制和地图 body 的 flex 收缩；地图按自身 CSS 最小高度完整渲染并推动根页面滚动。窄屏 3D 地球保底 430px（≤640）、平面图 450px；≤1279 为 500px。另修复基线 1280×720 地图底缘超出 panel 183px 的裁切：`@media (min-width:1280px) and (max-height:850px)` 下 Geo 根可滚、Grid/map-body/map 自然高度，右侧栏独立可滚、排行高度限制 `clamp(240px,30vh,300px)`，不改变 1920×1080 宽屏布局。
- **F35-05 computing 占位被误报无流量**：`geoState.ts` 的 `GeoStateFlags` 增加 `computing`；`data.computing=true` 时强制 `noTraffic=false`、`noPublicTraffic=false`，不让占位空数组推导“当前时间窗暂无流量”。`GeoPage.tsx` 在 computing 时优先显示唯一 `geo-computing-note`（后端正在重建、可能仅占位、不能据此判断无流量、完成后自动更新），抑制无流量/降级/未匹配误导说明；空地图标题为“数据重建中”、说明不声称无流量。BackendFreshness 的 `data-state=computing` 与后端生成时间/年龄保持。`computing=false` 的真正空窗仍显示既有 `geo-no-traffic-note`；仅内网流量仍显示 `geo-no-public-note`。

### 38.3 真实 Chromium 复测（合成数据，不是后端联调）
- 环境：Windows 本机真实 Chrome `159.0.8154.107`，用 `output/qa-geo-dual/qa_lib.py` 对当前构建的 dist 起本地服务并 mock 合成响应；不读凭据、不连接真实生产。主检查主题 `xuanqing`。5 个视口：`1920×1080、1280×720、1024×768、768×1024、390×844`。
- 专用复核脚本 `output/capture/t36-checks.py` → `t36-checks.json`（日志同名 `.log`）：**done=true，26 项检查全部 PASS，5 视口均无 pageerror/console error/脚本异常**。截图为 `output/capture/t36-{width}-{attack-graph|geo-globe|geo-flat|computing}.png`。
- 攻击链（各视口均无 panel 重叠，按事件→摘要→阶段→图→证据→时间线纵向）：图 panel 高度/内部舞台高度依次为 1920：549.63/486.38px；1280：264.02/400px（保留宽屏三列）；1024：480/416.75px；768：600/536.75px；390：523.27/430.02px。此前 1024 图仅 18px、768 与 390 仅 2px 的坍缩已消失。
- Geo 地图实际高度（3D / 平面）：1920：590.75/590.75px；1280：520/520px；1024：500/500px；768：500/500px；390：430/450px。所有视口两视角 map 均完整位于 map panel（contained=true、mapClippedByPanel=false），地图 panel、国家排行、未知位置、实时流（窄屏默认折叠，展开在流内）之间无重叠。1280×720 修复后根容器 scrollHeight 808 / clientHeight 614，在地图区域真实滚轮可从 scrollTop 0→194，底缘不再被隐藏裁切。
- 滚轮：总览 1024/768/390 在 `.tj-overview-page` 根真实 `mouse.wheel deltaY=420`，scrollTop 均 0→420（修复前为 0）；1920 内容无需滚动，滚轮由大屏缩放接收，`screen-zoom-indicator` aria-label 从“大屏缩放 100%”到“大屏缩放 110%”。1280×720 总览内容刚好 fit，无根滚动余量；滚轮落到内部告警列表时仅滚其自身 9px（scrollHeight 184 / clientHeight 175），没有触发全局缩放。sweep 同时确认 Geo/攻击链/拓扑窄屏可纵向滚。
- computing 夹具（空 points/arcs/countries、has_traffic=false、degraded=true、computing=true）在 5 视口全部 PASS：只渲染 `geo-computing-note`，无 `geo-no-traffic-note` / `geo-no-public-note` / `geo-backend-degraded-note`，空地图标题“数据重建中”，正文不含“当前时间窗暂无流量”，BackendFreshness 为 computing；没有把重建占位误报为空窗。
- 全路由响应式 sweep：脚本 `output/capture/t36-responsive.py`，结果 `t36-responsive-summary.json` / `.log`，5 视口×4 路由均 done，页面错误/console error 均 0。通用 heuristic 仍标出的 **1280×720 壳层/导航横向 overflow、footer 跑马灯裁剪/部分标签裁剪** 与该 sweep 基线相同，未由本任务修改，不能写成本任务已修；其余缺陷项数值以专用检查为准。
- 脚本修过测量错误后重跑（overlaps helper 未 return、overview 只查后代漏根自身、1920 应走缩放而非滚动）；是验证工具问题，不是产品通过依据。上述边界来自 DOM bounding rect、scrollTop 与可访问名称回读；未由人眼逐张审图。

### 38.4 新增/更新测试与最终验证
- 新增 `layouts/ScreenLayout.wheel.test.ts` 6 例：可滚容器向下/向上余量、边界、hidden/visible、嵌套内层到底转外层、只寻找到 boundary、delta 非法/非 Element。新增 `GeoPage.runtime.test.tsx` 2 例（computing 占位不误报无流量；computing=false 真正空窗/仅内网仍按旧提示），本文件合计 25 例。`geoState.test.ts` 追加 2 例；`screenF26.test.ts` 追加 4 例并核对实际 CSS 的 F35 小屏与 1280 矮屏规则、onWheel 检查顺序，该文件合计 11 例。旧断言未删、未 skip。
- 最终在本机 Windows、workdir `src/frontend` 顺序实跑：`npm run typecheck` exit 0；4 个定向文件 `ScreenLayout.wheel.test.ts` / `geoState.test.ts` / `screenF26.test.ts` / `GeoPage.runtime.test.tsx` 共 **4 文件 / 49 例**通过（9.06s）；全量 `npm test -- --reporter=dot` exit 0，**121 文件 / 980 例**通过（37.90s；stderr 仅共享工作树既有 React Router Future Flag 提示）；最后源码/CSS 修改后 `npm run build` exit 0，Vite 17.97s 成功（共享工作树构建证据，非发布）；`git diff --check` exit 0；本任务未提交、未改版本、未发布，交付时核对零 pyc/pyo。
- 改动：修改 `src/frontend/src/layouts/ScreenLayout.tsx`、`src/frontend/src/pages/screen/geoState.ts`、`GeoPage.tsx`、`screenF26.css`、`geoState.test.ts`、`GeoPage.runtime.test.tsx`、`screenF26.test.ts`、`src/docs/UI_QA.md`；新增 `src/frontend/src/layouts/ScreenLayout.wheel.test.ts`。截图/测量脚本/JSON 位于 `output/capture/t36-*`，不属产品源码。

### 38.5 未验证边界
- 真实浏览器测量使用合成夹具与 xuanqing 主题，未连接真实后端、数据库、WebSocket 或真实大规模点/弧；未逐像素对比四主题、深浅色对比度、hover/focus/触摸/软键盘/读屏。样式未改主题变量，全量原有主题/功能测试通过，但不等于四主题真机视觉验收通过。
- 未跑性能、帧率、内存或长时自动刷新；未验证超高/超窄或字体缩放下长期布局。1280×720 通用 sweep 的壳层横向溢出与基线同值，属既有、非 F35 修复范围；1280 宽屏三列攻击链图 panel 仍为较小历史高度（图内部舞台可见），F35 的五项验收以 1024/768/390 及 1920 保持为准。
- 未做独立验收，留 qa-real 在同一构建/独立环境复验所有视口与 F35 要点；交付/构建是共享工作树快照，可能含队友并行修改，本任务只声明以上文件归属。

---
## 39. 2026-12-18 F37-01 攻击链紧凑舞台修复与阶段标注（t40）

### 39.1 目标与改动范围
- 独立复验 F37-01：1280×720/1280×800/768×1024/390×844 的攻击链 3D 卡片被裁切或重叠，1920×1080 原透视构图也必须保留。本任务只修攻击链的舞台尺寸、自适应布局和紧凑模式下的阶段标注，不改攻击链页面高度/CSS、不改其他大屏页面、API、依赖、版本，不提交、不发布。
- 修改 `src/frontend/src/pages/screen/attackChain3d.ts`：`layoutAttackChainNodes` 的 projected 可行性保留顶部/底部安全区与两两不相交检查，水平只留 2px 舞台边缘守卫（不再用旧的宽横向安全区把本来能容纳的宽图逼成 packed）。因此 1920×1080 与 1024×768 保留透视投影构图；1280 矮舞台及 768/390 宽度仍按真实几何回落 packed。
- 修改 `src/frontend/src/pages/screen/AttackChainGraph3D.tsx`：舞台测量改为真实 `Math.round(rect.width/height)` 作为 SVG viewBox，仅在已测得正值过小时安全夹到至少 240×160；无测量（如 jsdom）仍回退既有宽高。此前把 1280×720 的真实 606×201 舞台高度抬到 260，SVG 又被等比缩小，138×48 的卡片实际只剩约 107×37；修复后真实舞台高度 201/271 等直接决定布局，不再二次缩放压缩卡片。
- 同一组件只改 packed 的阶段可视化：环境门环与轴线保留并随相机旋转（spine/phase 背景降低不透明度）；不在固定卡片位置渲染原始投影的浮动阶段圆标，改为每张真实卡片上方渲染阶段序号/名称/数量标签，带 `data-packed-phase`、`data-packed-node` 与既有 phase-label 类。projected 模式继续使用原门环、标签与透视节点；不预选关系、不改变既有 data-testid/aria、选中/详情、拖拽/键盘/滚轮、暂停/实时和 scope 契约。

### 39.2 回归测试（新增，不删旧断言）
- `attackChain3d.test.ts` 追加 2 例（本文件共 8 例）：用真实舞台尺寸验证 913.61×486.38、981.06×416.75 为 projected；606.41×200.77、735.28×536.75 为 packed 4×1；368×430.02 为 packed 2×2 且 snake 顺序正确。逐项断言卡片尺寸/内容位于舞台、两两不相交；节点数 1..16 时 singleton 不打包、其余全部拟合且最小可读尺寸 ≥108×40，无越界/重叠。
- `AttackChainGraph3D.test.tsx` 追加 1 例（本文件共 11 例）：spy `getBoundingClientRect` 返回 606×201，断言 `viewBox="0 0 606 201"`、3 个阶段门都存在、4 张实际卡片仍为 138×48；每个 packed 标签跟随对应 `data-node-key`、文本为两位数阶段序号 · 名称 · 1、无卡片/标签越界或相交；旋转后 yaw 与阶段门环 `d` 改变。该用例还保留不显示旧非 packed 投影标签的差异断言。

### 39.3 本机验证与真实 Chromium 复测
- workdir `src/frontend`，最终源码改动后的实跑：`npm run typecheck` exit 0；`npx vitest run src/pages/screen/AttackChainGraph3D.test.tsx src/pages/screen/attackChain3d.test.ts` exit 0，2 文件 / 19 例；`npx vitest run`（全量）exit 0，**121 文件 / 983 例**通过（38.84s，stderr 为共享树既有 Router Future Flag 等提示）；`npm run build` exit 0（9.99s）。全量旧 980 例保持通过，新增 3 例，没有 skip/删除旧断言。
- 使用当前重建的 dist 和合成 API 夹具，真实 Chromium `159.0.8154.107`，6 视口 × 4 主题，脚本 `output/capture/t40-browser-qa.py`，结果 `t40-browser-qa-summary.json` / `t40-browser-qa.log`：**24/24 PASS**，四主题几何一致，每例 errors/consoleErrors=0、卡片重叠 0、卡片不可见 0、文字不可见 0，`dist_unchanged=true`；同时已重新生成 24 张 `output/capture/t40-<theme>-<WxH>.png`。

| 视口 | 实际布局（四主题一致） | viewBox 舞台宽×高 | 图面板高 | 最小卡片命中比例 | 最小文字命中比例 |
| --- | --- | --- | --- | --- | --- |
| 1280×720 | packed 4×1，138×48 | 606.41×200.77 | 264.02 | 0.99909 | 1 |
| 1280×800 | packed 4×1，138×48 | 606.41×270.75 | 334 | 0.99894 | 1 |
| 1024×768 | projected，138×48 | 981.06×416.75 | 480 | 0.99623 | 1 |
| 768×1024 | packed 4×1，138×48 | 735.28×536.75 | 600 | 0.99879 | 1 |
| 390×844 | packed 2×2，138×48 | 368×430.02 | 523.27 | 0.99894 | 1 |
| 1920×1080 | projected，138×48 | 913.61×486.38 | 549.63 | 0.99849 | 1 |

- 逐像素 `elementFromPoint` 按每个节点卡片 1px 采样验证：所有真实卡片完整、内部区域无覆盖、四个文本都在各自卡片内且命中比例 1；这些是 DOM 几何测量，不以截图里“看起来可见”代替。1920×1080/1024×768/768×1024/390×844/1280×720 的舞台和面板数值以同一构建量得；整屏三列在 1920 仍为原布局，1280 宽屏矮面板保留既有页面高度设计，现在图内卡片已铺满可用舞台。
- 紧凑阶段标注/旋转二次真浏览器检查：脚本 `output/capture/t40-packed-labels-qa.py`，结果 `t40-packed-labels-summary.json` / `.log`，**24/24 PASS**。16 个 packed 用例均有 4 个唯一阶段标签（如 `01 · 侦察 · 1`、`02 · 初始访问 · 1`、`06 · 横向移动 · 1`、`08 · 数据渗出 · 1`），文本和实际卡片一一对应，完整位于舞台/视口内，标签两两及与卡片均无重叠，opacity=1。1024 与 1920 的 projected 用例标签数为 0（继续使用原投影圆标）。16 个 packed 用例真实按 ArrowRight 后 yaw 从 -18.0 到 -6.0，四个阶段门环 path 的 d 全部变化，证明 packed 未冻结 3D 旋转。

### 39.4 未验证边界
- 是真 Chromium，但为本地静态 dist + 合成响应夹具，不声称真实后端数据/所有节点分布/WebSocket 长时间刷新均已验证；没有跑帧率、内存、低端设备性能或真实手机触控。文字/卡片验证仍是几何与命中测量，不是人工逐张截图审美审阅，也没有重新做四主题对比度/全键盘/读屏审计。
- 复核截图由脚本输出，未使用图像理解模型判定；QA 的 24/24 为本成员自测，不代替 qa-real 独立复验。全量/构建为共享工作树当时快照，可能含队友并行改动；本任务未提交、未改版本、未发布、未读凭据，零 pyc。本任务变更文件仅上述 2 个源码 + 2 个测试 + 本 QA；`output/capture/t40-*` 是测试证据脚本/日志/截图，不是产品源码。
