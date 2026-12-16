# 溯澜 NDR 设计系统与界面规范（DESIGN_SYSTEM）

> 版本 v1.0 ｜ 归属：t1 architect（视觉方向/路由/组件规范）；t3 frontend-engineer（实现与组件库落地）。本文档是前端（`frontend/`）与设计走查（t19）的唯一视觉与交互依据。与之配套的接口见 `docs/API.md`，页面所需数据字段以 API.md 为准。

## 1. 设计定位

**产品**：溯澜 NDR —— 旁路镜像全流量采集、威胁检测、事件关联、全流量回溯、响应处置的网络安全运营平台。
**用户**：SOC 值守分析员（7×24 盯大屏与告警流）、应急响应工程师（查证据、切 PCAP、下发封禁）、安全管理员（规则、特征库、设备与用户）、值班领导（大屏态势）。
**核心场景**：① 指挥中心大屏（远距离 3–8 米观看，一眼读懂"有没有事、哪里有事、有多严重"）；② 控制台（长时间操作，密度高、证据链清楚、写操作有防误触确认）。
**视觉母题**：**"天镜 · 鉴"**——天青色的镜面与罗盘。采集是"观"（流动的天青轨迹），检测是"照"（镜面上的裂纹/节点发亮），研判是"鉴"（证据链串成一条可回溯的线），响应是"断"（朱砂色的截断与封禁）。大屏以**墨蓝夜色 + 天青流光 + 鎏金描边**营造"夜观星图"的指挥感；控制台沿用同一套暗色语言，但以**高信息密度、克制的描边、清晰的层级**服务操作，不做花哨装饰。

**设计原则**
1. **证据优先**：任何结论（告警/事件/AI 研判）旁边必须能一键下钻到证据（告警详情、流、DNS、TLS、文件、PCAP、日志）。
2. **状态可辨**：真实 vs 模拟、实时 vs 降级、生效 vs 待审批——用固定徽标与颜色表达，不靠"感觉"。
3. **三击内可达**：从大屏到一条 PCAP 取证，最多三步（告警 → 事件 → 流/PCAP）。
4. **危险操作有摩擦**：真实响应、主机重启、网络配置、服务重启必须走确认弹窗 + 确认令牌流程（见 §8）。
5. **离线可用**：不依赖外部字体 CDN、地图瓦片服务、图标 CDN；全部资源本地打包。

**反模式（禁止）**：紫蓝渐变"AI 风"卡片首页；满屏发光霓虹与赛博朋克噪点；奶油色护眼底；圆角药丸遍地；纯装饰性动画；把"模拟执行"结果渲染成绿色成功而无任何标注；大屏堆叠超过 6 张图表无主次。

## 2. 色彩系统（Design Tokens）

定义于 `frontend/src/styles/tokens.css`（CSS 变量，前缀 `--tj-`），Tailwind 通过 `tailwind.config` 映射。**所有组件必须使用 token，不得写裸色值**（图表除外，图表取同一 token 的 JS 常量）。

### 2.1 基底（墨蓝夜色）

| Token | 值 | 用途 |
|---|---|---|
| `--tj-bg-0` | #070C15 | 大屏/控制台最底层背景（近黑的墨蓝） |
| `--tj-bg-1` | #0B1322 | 页面主背景（大屏分区底、控制台内容区） |
| `--tj-bg-2` | #101B2E | 卡片/面板/浮层底 |
| `--tj-bg-3` | #16243A | 悬浮/选中/表头/输入框底 |
| `--tj-bg-4` | #1E3050 | 加深悬浮/图表网格带 |
| `--tj-line-1` | rgba(120,170,220,0.12) | 细分隔线、卡片描边 |
| `--tj-line-2` | rgba(120,170,220,0.22) | 输入框/表格行分隔/强调描边 |
| `--tj-line-gold` | rgba(214,180,104,0.45) | 大屏面板鎏金描边、聚焦态装饰角标 |
| `--tj-scrim` | rgba(3,7,13,0.72) | 弹窗/抽屉遮罩 |

### 2.2 文字

| Token | 值 | 用途 |
|---|---|---|
| `--tj-text-1` | #E8F1FA | 主文字（标题、关键数值） |
| `--tj-text-2` | #A9BCD2 | 次级文字（正文、表格内容） |
| `--tj-text-3` | #6E8199 | 辅助文字（标签、时间、占位符） |
| `--tj-text-4` | #4A5B72 | 禁用、水印 |

### 2.3 主色与强调

| Token | 值 | 语义 |
|---|---|---|
| `--tj-cyan-500` | #2FB6D9 | 天青主色：链接、主按钮、选中、数据流 |
| `--tj-cyan-400` | #55CDEB | 天青亮：hover、图表主线、焦点环 |
| `--tj-cyan-700` | #1B7E9C | 天青暗：主按钮按压、图表辅助线 |
| `--tj-cyan-soft` | rgba(47,182,217,0.14) | 天青浅底（选中行、标签底） |
| `--tj-gold-500` | #D6B468 | 鎏金：大屏面板边角、重点 KPI 描边、高优先级徽标底 |
| `--tj-gold-soft` | rgba(214,180,104,0.14) | 鎏金浅底 |
| `--tj-cinnabar-500` | #E0503C | 朱砂：紧急/严重告警、危险操作、攻击线 |
| `--tj-cinnabar-600` | #C8382A | 朱砂深：危险按钮按压、封禁标记 |
| `--tj-cinnabar-soft` | rgba(224,80,60,0.16) | 朱砂浅底 |

### 2.4 语义与严重级（严重级映射固定）

| Token | 值 | 用于 |
|---|---|---|
| `--tj-sev-critical` | #E0503C | critical（朱砂） |
| `--tj-sev-high` | #F08A3C | high（橙） |
| `--tj-sev-medium` | #D6B468 | medium（鎏金） |
| `--tj-sev-low` | #4C9BE8 | low（钴蓝） |
| `--tj-sev-info` | #7E93AB | info（灰蓝） |
| `--tj-ok` | #3FBF8F | 成功、在线、已封禁生效、健康 |
| `--tj-warn` | #E0A63C | 警告、降级、待处理 |
| `--tj-danger` | #E0503C | 错误、失败、离线告警（critical 共用） |
| `--tj-simulated` | #9B7BE0 | **模拟**徽标专用（紫，唯一不在主色系中的颜色，用于强制区分"非真实执行"） |

**严重级组件**：`SeverityBadge` 使用"色点 + 文案（中文：严重/高/中/低/信息）"，大屏 KPI 用色条。**模拟/降级徽标**：`SimBadge`（紫，`模拟`）、`FallbackBadge`（紫描边，`本地降级`）、`PendingBadge`（金，`待审批`）在任何出现位置都不可省略。

### 2.5 图表色序（ECharts 系列色，固定）

`["#2FB6D9", "#D6B468", "#E0503C", "#3FBF8F", "#4C9BE8", "#9B7BE0", "#F08A3C", "#7E93AB"]`（天青 → 鎏金 → 朱砂 → 青绿 → 钴蓝 → 紫 → 橙 → 灰蓝；与 `--tj-chart-1..8` 对应）。地理攻击弧线用朱砂（攻击 → 目标）与天青（正常流向）。禁止彩虹色序、禁止默认 ECharts 色盘。

### 2.6 主题

仅 **暗色主题**（"墨鉴"）。登录页与大屏允许使用题头插画式背景（CSS/SVG 生成的镜面罗盘与星图轨迹，运行时无外部资源）。不提供浅色主题，避免与证据截图/大屏混用造成误读。

## 3. 字体与排版

**字体栈（离线，系统字体优先）**
- 正文/界面：`--tj-font-sans` = "Noto Sans SC", "Source Han Sans SC", "PingFang SC", "Microsoft YaHei", "Hiragino Sans GB", "Segoe UI", system-ui, sans-serif。若打包体积允许，仅内嵌 Noto Sans SC 的 400/500/700 子集（woff2）；否则纯系统栈。
- 展示（大屏主标题、事件标题）：`--tj-font-display` = "Noto Serif SC", "Source Han Serif SC", "Songti SC", "SimSun", serif —— 用于大屏顶部站名、攻击链标题、"鉴"字水印；**控制台正文与表格不使用衬线体**。
- 等宽/数字：`--tj-font-mono` = "JetBrains Mono", "DejaVu Sans Mono", "Cascadia Mono", Consolas, "SFMono-Regular", monospace —— IP、端口、哈希、时间戳、CVE、规则 SID、KPI 数字（`font-variant-numeric: tabular-nums`）。

**字号阶梯（1.25 比例，控制台基 13px，大屏基 16px）**

| 名称 | 控制台 | 大屏 | 用途 |
|---|---|---|---|
| display | 28/34 600 | 44/50 600 display | 登录标语、事件标题、大屏站名 |
| h1 | 20/28 600 | 32/40 600 | 页面标题 |
| h2 | 16/24 600 | 24/32 600 | 区块标题 |
| body | 13/20 400 | 16/24 400 | 正文、表格 |
| small | 12/18 400 | 14/22 400 | 辅助说明、标签 |
| caption | 11/16 400 | 12/18 400 | 时间戳、列头、脚注 |
| kpi | 30/34 600 mono | 40/44 600 mono | 大屏与总览数字 |

**规则**：正文行宽 ≤ 80 字符（表单/说明区 max-width 64ch）；标题不使用全大写英文短语；不单独给一个词上色加粗来"点睛"；中文不与英文混排空格；数字千分位（`12,345`）、字节用二进制单位（`KB/MB/GB/TB`，保留 1 位小数）、速率 `pps / Mbps`、百分比 1 位小数。时间显示本地时区 `YYYY-MM-DD HH:mm:ss`，悬停 tooltip 显示 UTC ISO 与相对时间；存储与 API 一律 UTC。

## 4. 间距、形状与层级

- **间距**：4px 基（4, 8, 12, 16, 20, 24, 32, 40, 48）；卡片内边距 16（紧凑表格卡片 12）；页面边距 24（大屏 32）。
- **圆角**：`--tj-radius-sm 3px`（标签、输入框）、`--tj-radius-md 6px`（卡片、按钮、弹窗）、`--tj-radius-lg 10px`（大屏面板）。不出现全圆角药丸按钮（除状态小圆点/开关）。
- **描边与分割**：卡片 1px `--tj-line-1`；大屏面板 1px 边 + 四角 12px 鎏金 L 形角标（`::before/::after` 或 SVG border-image）；hover 提升到 `--tj-line-2`。分割线不做投影。
- **阴影**：控制台浮层 `0 8px 24px rgba(0,0,0,.45)`；大屏不使用柔和阴影，用描边与亮度分层。
- **层级 z-index**：`--tj-z-dropdown 100 / sticky 200 / drawer 300 / modal 400 / toast 500 / tooltip 600`。
- **全局纹理**：大屏背景叠加极淡的 48px 网格（`rgba(120,170,220,.05)`）与顶部径向天青辉光；控制台不加纹理。

## 5. 布局

- **控制台外壳**（`AppLayout`）：左侧固定导航 232px（折叠 64px，状态存 localStorage）＋ 顶部栏 56px（面包屑/站点名、全局搜索 ⌘K/Ctrl-K、WS 连接状态灯、待播播报指示灯、当前用户/角色、退出）＋内容区（padding 24，max-width 不限制，表格/图表自适应）。全局搜索打开命令面板：可输 IP/域名/哈希/URL/告警 UID 跳转；快捷入口（新建检索、进入大屏）。
- **大屏外壳**（`ScreenLayout`）：16:9 设计基准 1920×1080，使用 `transform: scale` 等比缩放适配（以 1920×1080 为画布，按窗口缩放居中），1920 以下保持 16:9 黑边；顶栏 72px（站名"溯澜 NDR"衬线体 + 实时时钟 + 示警总数 + 四屏切换 + 全屏按钮 + 返回控制台），底栏 40px（数据同步状态、WS 状态、滚动最新告警 ticker）。四屏切换不整页刷新，路由切换带 200ms 淡入；每 15s 软刷新（并在 WS 事件到达时局部更新）。
- **响应式断点**：`sm 640 / md 768 / lg 1024 / xl 1280 / 2xl 1536`。控制台在 < 1024 时侧栏折叠为抽屉；表格允许横向滚动（首列固定）。大屏不要求移动端，但 1366×768 须可缩放可读。
- **看板栅格**：12 列，gap 16；大屏主要分区按 4:4:4 或 3:6:3 切分，每屏最多 1 个主视觉 + 4 个次要面板。

## 6. 组件清单与规范（前缀 `Tj`，基于 Radix UI 原语 + 自研样式，图标 lucide-react）

**基础**
- `TjButton`：primary（天青实底，文字 #04131C）、secondary（透明/描边）、ghost、danger（朱砂实底）、outline-danger（朱砂描边）；尺寸 sm 28 / md 32 / lg 36 高；loading 时内嵌 14px 旋转指示并禁用；图标可前/后置。危险操作（真实响应、删除、重启、封禁）必须用 danger 型并在弹窗内二次确认。
- `TjInput / TjTextarea / TjSelect / TjMultiSelect / TjCheckbox / TjSwitch / TjRadio / TjSlider / TjDateRangePicker`：高度 32；底 `--tj-bg-3`；聚焦 2px 天青焦点环（`box-shadow: 0 0 0 2px rgba(47,182,217,.45)`）；错误态朱砂边 + 下方错误文案；必填项打 ★ 前置；带单位/后缀（如 `分钟`）用内嵌 adornment。日期范围选择器默认给快捷项：近 1 小时 / 6 小时 / 24 小时 / 7 天 / 30 天（与 API window 对齐，起止不可超 90 天）。
- `TjTag`：语义色浅底+描边+文字；severity 用 SeverityBadge；可关闭标签用 ×。`TjBadge` 用于计数（红点）。`SimBadge` / `FallbackBadge` / `PendingBadge` 固定文案与紫/紫/金色，不可自造同义徽标。
- `TjTooltip`：黑底 `--tj-bg-0` + 1px 边，延迟 200ms；IP/哈希等可复制字段悬停显示完整值 + 复制按钮。
- `TjCopyButton`：复制成功 1.2s 内图标切换为对勾。

**数据展示**
- `TjTable`（基于 TanStack Table）：表头 12px `--tj-text-3` 12/500、底 `--tj-bg-3`、sticky 表头；行高 40（紧凑 34）；斑马纹禁止，用行间 1px 线 + hover 天青浅底；选中行底色 `--tj-cyan-soft`；支持列排序（服务端排序由 API 支持的字段提供）、列显示切换、行展开（事件证据）、首列固定；空态、加载骨架（6 行 shimmer 160ms 周期，受 `prefers-reduced-motion` 关闭）、错误态（附重试）。分页控件固定在表格底右：共 N 条 · 每页 20/50/100/200 · 页码跳转。
- `TjEmptyState`：图标（线性，天青灰）+ 一句说明 + 主操作（如"调整时间范围"/"新建"）。文案具体，如"该时间窗内没有检测到告警"。
- `TjDescriptionList`：详情页键值对（2 列），标签在上（12px 灰），值在下（13px，等宽用于 IP/哈希）。
- `TjCodeBlock`：等宽 12px，带复制、行号可选、最大高度 320 滚动，JSON 语法着色用 token 色系。
- `TjStat / TjKpiTile`：大数字用 `--tj-font-mono` 600 + 小标签；同比/环比用小箭头 + 语义色；**不使用渐变文字**；大屏 KPI 底部 2px 状态色条。

**反馈与浮层**
- `TjModal`（内容区最大 640 宽，标题 16/600，右下操作主次并排，遮罩点击不关闭——防误触，Esc 关闭）；`TjConfirmDialog`（危险确认）：标题"确认{操作}？"、操作对象、影响说明（红色高亮列出：是否真实执行/模拟、目标、设备）、危险按钮文案用动词（"确认封禁"），不带"确定"模糊词。
- `TjDrawer`（右侧 480/640 宽，用于快速查看告警详情而不离开列表，深链 `?drawer=alert:{id}`）；`TjToast`（右上，成功/失败/信息，3–5s 自动消失，错误不自动消失）；`TjTabs`（下划线型，深链可带 `?tab=`）；`TjProgress`；`TjSkeleton`。
- `TjBanner`：页面级提示条——模拟模式（紫）、演示数据（金）、只读/无权限（灰）、WS 断开（橙，带重连中）、后端降级（橙，如 AI 降级）。

**领域组件**
- `SeverityBadge`、`StatusPill`（告警/事件/动作/投递/探针状态统一小色点+文案）、`RiskScore`（0–100 小横条 + 数字，色阶取自严重级）、`AssetChip`、`IocChip`（类型图标 + 截断值 + 可复制）、`MitreBadge`（T 编号 + 中文战术名）、`KillChainRibbon`（10 阶段横条，命中阶段点亮，可点击过滤）。
- `TimeRangeBar`（时间窗快捷项 + 自定义 + 时区提示）；`FilterBar`（检索框 + 下拉筛选 + 刷新 + 结果统计；筛选状态同步到 URL query，刷新/分享保持）。
- `EvidencePanel`（告警/事件证据：IP、规则、签名、流摘要、IOC 命中、AI 研判卡片、跳转按钮）；`AttackChainGraph`（ECharts graph，见 §9.4）；`TopologyGraph`；`GeoAttackMap`；`TrendChart`；`SeverityDonut`；`TopBarList`。
- `AiInsightCard`：展示 `summary/verdict/confidence`、影响、MITRE、建议下一步、回复建议列表（每项带"需确认"标识、点击跳转到响应动作创建页并预填参数，**不直接创建**）；`is_fallback=true` 时顶部显示 `FallbackBadge` 与"本地规则引擎生成"说明；远程生成时显示模型名。
- `AiChatPanel`：右滑抽屉/独立页；消息气泡（用户右侧天青浅底、助手左侧 bg-2 描边）、流式打字机（按 SSE delta 追加，光标闪烁可关）；工具/上下文引用以 `IocChip/AssetChip` 形式出现；输入框支持 Enter 发送、Shift+Enter 换行；停止生成按钮；"基于上下文: 告警 #123"标签；每条助手消息脚注：provider、model、tokens、延迟、fallback 徽标。
- `BroadcastPlayer`（见 §10）与 `Toast/通知`。
- `PageHeader`（标题 + 一句话说明 + 右侧操作区）；`SectionCard`（标题 + 右侧操作 + 内容，无多余阴影）。

## 7. 全部路由与页面清单

路由定义于 `frontend/src/router.tsx`；左侧导航分组顺序与下表一致。权限列：V=viewer+，A=analyst+，D=admin；门控规则见 §8.1。

### 7.1 大屏（`/screen/*`，独立布局，无侧栏；需登录 V）

| 路由 | 页面 | 主视觉 | 数据来源（API.md） |
|---|---|---|---|
| `/screen/overview` | 态势总览屏 | 中央"威胁脉冲"：近 24h 告警趋势大图 + 当前活跃事件条带；上方 5 个 KPI（近 1 小时告警、活跃事件、高危资产、在线探针、流量速率）；左右两侧：严重级分布环、Top 攻击源、最新告警流（滚动）、最新事件；底部 ticker | `GET /dashboards/overview?window=realtime`（默认实时=最近 60 秒、约 3s 轮询；显式 `?window=24h` 等历史窗口仍可用）；WS topics alerts/incidents/stats/probes；`GET /broadcasts/queue` |
| `/screen/topology` | 网络拓扑屏 | 节点-链路拓扑（资产为节点、探测探针为独立节点，风险着色、攻击边流动动画） | `GET /dashboards/topology?window=realtime&limit=80`（默认实时；显式历史窗口如 `?window=24h` 可用）；WS alerts/incidents/stats；点击节点打开侧边抽屉显示资产摘要（/assets/{id}/profile） |
| `/screen/geo` | 地理态势屏 | 世界地图（本地 SVG/GeoJSON 离线）+ 攻击弧线（源 → 目的，朱砂/天青）+ 目标点脉冲；右侧国家排行与高危来源列表 | `GET /dashboards/geo?window=realtime`（默认实时；显式 `?window=24h` 等历史窗口可用；`degraded / geo_source` 需显示"演示地理数据"提示）；无真实 GeoIP 时用演示段，并显示 `Banner` |
| `/screen/attack-chain` | 攻击链屏 | 攻击链时间轴 + 阶段泳道（Kill Chain 10 阶段）+ 最新高危事件卡（可切换事件） | `GET /dashboards/attack-chains?window=realtime&limit=20`（默认实时；显式历史窗口可用）；`GET /incidents/{id}/attack-chain`；WS incidents |
| `/screen/login` | —（无） | 大屏仅登录后可访问；未登录重定向 `/login?next=/screen/overview` | — |

**大屏约束**：每屏最多 1 个主动画（脉冲/弧线/流动边）；动画在 `prefers-reduced-motion` 或"低动态模式"设置下退化为静态高亮；大屏不显示滚动条；字体不小于 14px；默认实时窗口按 `realtime`（最近 60 秒、约 3s 轮询）刷新；显式历史窗口（`?window=24h` 等）保持低频刷新并保留 15s 软刷新，不再被实时 WS 推送拉成高频请求；数据为空时显示"暂无数据"占位而非空白；顶部四屏切换（总览/拓扑/地理/攻击链）+ 时钟 + 事件总数 + ⛶ 全屏 + 返回控制台。

### 7.2 控制台（`/` 系列，`AppLayout`）

| 路由 | 页面 | 权限 | 核心内容 / 主要 API |
|---|---|---|---|
| `/login` | 登录 | 公开 | 左：品牌题头（"溯澜 · 以镜观流，以鉴断链"、星图罗盘 CSS 绘制、版本号）；右：登录表单（用户名/密码/显示密码、记住用户名、错误提示含剩余锁定提示、默认账号提示仅 demo 环境显示）。首次登录 `must_change_password=true` → 强制跳转 `/change-password`（全屏，不可跳过）。支持 `next` 回跳。 |
| `/change-password` | 强制/主动改密 | V | 旧密码/新密码/确认 + 复杂度规则实时校验 + 强度条；成功后重新登录。 |
| `/dashboard` | 总览 | V | KPI 卡 5–6 个、告警趋势、严重级分布、Top 源/类型、最新告警与事件表、Top 高危资产、系统健康条（各组件状态）、待审批响应动作数（链接到 /response?status=pending_approval）、在线探针与节点状态摘要。`GET /dashboards/overview`。 |
| `/capture` | 采集与解析 | V | 页签：任务（`/capture/tasks`：新建/启动/暂停/继续/停止/删除、实时计数轮询 3s 或 WS capture；live 不可用提示与演示降级说明）、接口（`/capture/interfaces` 自动推荐采集口、raw_capture/simulated 状态）、PCAP 库（列表、上传（拖拽）、下载、删除、统计）、流量（`/capture/flows` 列表 + 详情抽屉 + 查看 PCAP）、DNS（`/capture/dns`）、TLS（`/capture/tls` 含证书与 JA3/JA4）、还原文件（`/capture/files` 下载 A+）。列表筛选同步 URL。 |
| `/detection` | 检测引擎与规则 | V | 页签：引擎概览（`/detection/engines` 6 个引擎开关/状态、最近告警统计、summary）、IDS 规则（表格：SID/名称/严重级/协议/模式/启用/内置标记、新建/编辑抽屉含 pattern 预览与测试? 支持导入/导出、内置规则仅启用/严重级/置信度可编辑并提示）、AV 特征（同构：hash/字节模式/启发式规则、文件扫描手动作业入口）、特征库升级（`/signatures/status`、包列表（版本/状态/规则数/激活时间、导入包、激活/回滚（admin））、升级源管理（admin）、立即升级与历史（轮询/或手动刷新，显示进行中状态））。页签深链 `?tab=engines|ids|av|upgrade`。 |
| `/events` | 事件工作台 | V | 列表（标题/严重级/状态/攻击类型/告警数/首末时间/负责人）+ 筛选（状态、严重级、时间、搜索、攻击类型）+ 视图切换（列表/看板按状态列）+ 手动新建事件。 |
| `/events/:id` | 事件详情 | V | 头部：标题、事件 UID、严重级、状态流转（下拉，受状态机约束）、负责人、时间范围、操作（编辑、关闭、删除 admin、AI 研判、生成报告、创建响应动作 A）。主体页签：**概览**（摘要、指标、受影响资产、Kill Chain 阶段带、最新攻击链缩略图）、**攻击链**（完整 `AttackChainGraph` + 重建按钮 + 节点证据侧栏）、**告警**（关联告警表，链接/解除关联 A）、**时间线**（纵向时间线 + 添加备注）、**评论**（评论流 + 输入框）、**AI 研判**（事件研判卡 + 生成按钮，缓存命中提示）、**证据/响应**（关联响应动作列表与状态）。深链 `?tab=`。 |
| `/alerts` | 告警中心 | V | 列表（时间、严重级、标题/类型、来源引擎、源/目的、状态、事件关联、命中次数、负责人）+ 多条件筛选 + 批量操作（确认、误报、分配、忽略；A）+ 统计条（按严重级/状态）+ 行内快速状态切换。点行打开右侧 `TjDrawer` 告警详情（证据、源目的/资产、流/DNS/TLS/文件/PCAP 跳转、AI 研判按钮、升级为事件、创建响应动作 A、误报、时间线）。深链 `/alerts/:id` 为独立页（与抽屉同组件，用于分享）——**路由列表包含 `/alerts/:id`**。 |
| `/alerts/:id` | 告警详情页 | V | 同上抽屉全屏版：完整证据、原始 JSON 折叠、关联流与 PCAP 下载/跳转、触发规则/签名、IOC 命中（情报来源）、关联事件链接、AI 研判卡（`POST /ai/insights kind=alert_triage`）、响应动作（模拟/真实/待审批徽标）、处置记录。 |
| `/search` | 全流量回溯检索 | V | 顶部大搜索框（支持 `ip:` `domain:` `hash:` `file:` `user:` 语法提示）+ 范围选择（全部/流/DNS/TLS/文件/日志/告警/IOC）+ 时间范围（默认近 24 小时，最长 90 天）+ 类型筛选（协议、端口、国家等按 scope 变化）+ 结果视图：`scope=all` 时分组卡片（每组 Top 5 + 查看全部）；单 scope 为表格 + 详情抽屉 + 查看 PCAP。保存搜索（下拉：我的/共享/新建/管理）。**PCAP 取证**：在流/告警/事件/时间窗上下文提供"提取 PCAP"（流→flow、告警→alert、时间窗→window），弹出 `ExtractPcapDialog`：名称、BPF 可选、最大包数、提示同步上限 60s；成功返回下载链接并 toast + 跳转 PCAP 库；无数据 409 显示具体原因。密码/明文载荷显示时对敏感字段做掩码（如 Authorization、Cookie、password=）并标"已掩码"。 |
| `/assets` | 资产 | V | 列表（IP、主机名、MAC、类型、重要级别、负责人/部门、风险分、标签、最近发现、告警数）+ 统计 + 筛选（状态、内部/外部、类型、重要级、风险级、标签）；新建/编辑（A）、删除（D）、导入（A，CSV/JSON 上传+预览+结果统计）、导出（V/A 规则按 API）、**发现候选**页签（`/assets?tab=candidates`：确认入库/合并/忽略）、"被动发现"运行按钮（A，显示来源与 lookback）。深链 `?tab=list|candidates`。 |
| `/assets/:id` | 资产画像 | V | 概要（身份信息、风险分构成、重要级别、标签、来源）、最近告警/事件、流量趋势（minichart）、开放服务、通信对端 Top、关联 IOC、日志命中、还原文件；操作：合并（A，选择被并入资产）、编辑、新建事件/检索该资产。 |
| `/intel` | 威胁情报 | V | 页签：IOC 库（表格：类型/值/威胁类型/等级/置信度/来源/命中次数/有效期/启用；筛选；新建/编辑（A）/删除（A）/批量启用禁用删除（A）；导入（A：CSV/JSON/TXT 粘贴或上传 + 格式示例 + 结果统计）/导出）、情报查询（输入框自动推断类型 + 类型下拉 → 查询结果卡：判定/评分/各来源明细/本地命中/`degraded` 提示 + 查询历史）、Provider 配置（A：列表/新建/编辑/测试/删除，api_key 不回显）、沙箱分析（提交表单：选择还原文件或 hash? **约定：仅能选已还原文件 file_id**；引擎 local_static/simulated，显示"静态分析，不执行样本"边界提示；结果卡：判定/家族/评分/时间线/网络指标/限制说明；列表历史）。深链 `?tab=iocs|lookup|providers|sandbox`。 |
| `/ai` | AI 助手 | V | 三栏：左会话列表（新建、搜索、归档/删除，kind 标签：助手/研判/报告）；中消息流（`AiChatPanel`）；右上下文面板（当前上下文类型/ID、引用告警或事件摘要、快捷提问建议）。顶栏：模式徽标（远程/本地/降级）、Provider 选择（若用户可切换：默认/指定）、隐私模式指示（脱敏开启时显示"已脱敏"提示）。输入框下方提示"AI 建议仅供参考，响应动作需人工确认"。支持 `/ai?conversation={id}` 深链与 `/ai?context=alert:{id}` 新建带上下文会话。 |
| `/reports` | 报告中心 | V | 列表（标题、类型、周期、状态、provider/fallback、创建人、时间）+ 新建报告抽屉/弹窗（daily/weekly/incident/custom、事件选择、周期、格式、可选补充提示）+ 报告预览（Markdown 渲染，标题/表格/列表样式统一；JSON 视图切换）+ 下载 md/json + 删除（A）。定时报告设置入口（admin → 跳 /system?tab=ai）。 |
| `/response` | 响应处置 | V | 列表顶部统计卡（总数/待审批/成功/失败/模拟/真实）；筛选（状态、动作类型、设备、是否模拟、时间）；操作列表（类型、目标、设备/厂商、状态、模拟/真实徽标、dry_run、请求人/审批人、时间、重试次数）；行操作：查看（详情抽屉：参数、结果 JSON、执行日志、审批信息、回滚按钮）、批准/拒绝（D 弹窗可填备注；isolate/restore 走确认令牌）、取消、重试、回滚。页签：动作（`/response?tab=actions`）、策略（A：列表+编辑抽屉，条件构建器：字段/操作符/值 + AND/OR；动作类型、设备、mode、dry_run、priority、enabled）、防火墙设备（列表：厂商/模式徽标/URL/启用/最近测试；编辑抽屉动态渲染厂商 config_fields；测试按钮；新建时 mode=live 不可用则灰显并提示环境未开启）、厂商支持矩阵（只读卡片）。新建手动动作入口（"新建动作"弹窗：动作类型选择、目标、设备、关联事件/告警、dry_run 默认开、说明；提交后按返回状态提示"已模拟执行"/"等待审批"/错误）。 |
| `/notifications` | 通知与播报 | V | 页签：播报队列（`/broadcasts`：列表：文本/优先级/模式/状态/创建时间/过期时间；操作：重播、静默、手动新建播报（A）；播报播放器在右下全局浮层，见 §10）、通知渠道（列表+编辑抽屉：类型切换动态表单、事件订阅多选、最低严重级、测试按钮；密钥字段占位显示"已配置（不显示）"）、路由（条件、静默时段、限流、去重窗口、模板）、投递记录（列表：渠道/事件/标题/状态/尝试次数/错误/时间；失败可重试 D；详情抽屉含 payload 与响应）、统计摘要（近 24h 各状态数量、各渠道成功/失败）。深链 `?tab=broadcasts|channels|routes|deliveries`，旧路径 `/broadcasts` 可重定向到 `/notifications?tab=broadcasts`（或保留独立页，二者择一由 t17 落地并在此登记）。 |
| `/logs` | 日志接入 | V | 页签：日志源（列表+启停（D）+新建/编辑（D）：syslog_udp/syslog_tcp 端口默认 5514、http、file（受 data/logs 内限制）、demo；状态与计数）、日志检索（时间、源、严重级、源/目的 IP、用户名、动作、日志类型、关键字；结果表：时间/源/设备/级别/源目的/用户/动作/消息，点开详情含 raw）、快速导入（D：文件上传 + 格式选择 + 结果统计）、统计（按严重级/源/类型、Top IP、时间线小图）。 |
| `/distributed` | 分布式探针 | V | 顶部统计（节点总数/在线/离线/降级/待同步积压）；节点卡片或表格（节点 ID/名称/组/状态灯/版本/平台/采集口/最近心跳/积压/流量计数/CPU/内存/磁盘/时钟偏差）；详情抽屉/页面（配置编辑（D）：采集口、BPF、采样率、备注；命令下发（D）：reload_config/start_capture/stop_capture/sync_now/ping；同步状态各 data_type 的 last_seq/时间；最近批次（状态、记录数、重复数、错误）；最近命令）；注册令牌管理（D：创建（明文只显示一次+复制+提示保存）、列表、吊销）；批次列表（全局，过滤状态/类型/节点）；探针接入引导（步骤：一键安装命令、注册令牌、验证）——命令文本含 center_url 与令牌占位。 |
| `/network` | 网络配置 | V | 页签/分区：网卡（列表：名称、角色徽标"管理口/采集口"、状态、MAC、速率、MTU、IPv4/前缀、网关、模式；编辑抽屉：元数据直接保存；L3 配置修改提示"将触发确认令牌"+确认弹窗；非 Linux 显示模拟徽标与说明）、静态路由（表格 + 新建/编辑 + 应用按钮（确认弹窗）、可展示系统路由只读区）、DNS（服务器列表编辑、search_domains、应用按钮）。所有"应用"操作返回 simulated 时显示与模拟结果一致的提示（非成功绿色）。 |
| `/system` | 系统设置 | V（写 D） | 页签：基本/站点（site.name、site.timezone）、安全（会话、密码策略、登录锁定、确认令牌 TTL）、保留策略（retention.*）、采集（capture.*）、检测（detection.*，引擎开关中的行为/异常/情报/沙箱）、分析（analytics 检测器默认配置？→ 指向 /detection 或内嵌 JSON 表单）、AI（ai.enabled/privacy/context/cache、定时报告）、升级（upgrade.*）、响应（response.*）、主机与运维（host.ops_enabled、服务列表 + 重启按钮（确认弹窗+令牌）、主机重启（确认弹窗+令牌+延迟秒数，功能关闭时按钮禁用并提示））、通知与播报（notification.*、broadcast.*）、探针（probe.*）、GeoIP 数据（记录表 CRUD + 导入 + 导出 + 查询测试 + 重建，显示 demo 记录数）、演示（demo.traffic_enabled、geo.demo_seed_enabled）。表单按 `type/min/max/options` 生成；只读键禁用并标注"由特征包管理"；保存按钮统一在页签底部（未变更禁用），保存后 toast；409 LIVE_MODE_DISABLED / HOST_OPS_DISABLED 显示为行内错误并回滚该开关。 |
| `/system/users` | 用户与令牌 | D | 用户表（用户名/角色/状态/最近登录/锁定状态；新建、编辑角色、重置密码、启用禁用、解锁；最后一个管理员不可降级/禁用——错误 409 last_admin 明示）；我的 API 令牌（任何角色，列出自己的、创建（弹窗：名称、角色范围只能≤本人、scopes 选择、过期时间；明文只显示一次+复制+警示）、吊销）。 |
| `/system/host` | 主机实时监控 | V | 实时主机性能页（`GET /system/host/metrics`，每 2 秒串行轮询，上一请求未返回不发下一次）：概览（主机名/OS/内核/架构/CPU 型号/核心数/运行时长）、KPI 6 项（CPU/内存/系统负载/进程/网络吞吐/磁盘 IO）、CPU 环形与每核心柱状、CPU/内存趋势、网络吞吐与网卡明细、磁盘容量与 IO、Top 进程（可排序，剔除系统空闲进程）、传感器与采集能力；支持时间窗（近 1/5/15 分钟）、暂停刷新、立即刷新；接口异常保留上次数据并提示；403 显示无权限空态；采集能力缺失以 Banner 标注降级。入口：`/system?tab=host` 页内「打开实时监控页」与系统设置页头快捷入口。 |
| `/system/host` | 主机实时监控 | V | 实时主机性能页（`GET /system/host/metrics`，每 2 秒串行轮询，上一请求未返回不发下一次）：概览（主机名/OS/内核/架构/CPU 型号/核心数/运行时长）、KPI 6 项（CPU/内存/系统负载/进程/网络吞吐/磁盘 IO）、CPU 环形与每核心柱状、CPU/内存/Swap 趋势（Swap 趋势由前端按本次页面实时采样累积，与 history 时间戳对齐）、物理内存与交换分区使用率条、网络吞吐与网卡明细、磁盘容量与 IO、Top 进程（可排序，剔除系统空闲进程）、传感器与采集能力；支持时间窗（近 1/5/15 分钟）、暂停刷新、立即刷新；接口异常保留上次数据并提示；403 显示无权限空态；采集能力缺失以 Banner 标注降级。入口：`/system?tab=host` 页内「打开实时监控页」与系统设置页头快捷入口。 |
| `/system/audit` | 审计日志 | D | 表格（时间、用户/来源 IP、动作、资源、结果、HTTP 方法/路径、状态码、request_id）+ 筛选（用户、动作、资源类型、结果、时间、q）+ 详情抽屉（detail JSON）+ 导出（CSV/JSON，上限 5 万行提示）。 |
| `/about` | 关于 | V | 产品介绍与版本信息（`GET /version`、`GET /system/info`）：名称、版本、构建、Python 版本、运行平台、能力开关列表（演示模式/真实采集/真实响应/主机运维/AI 远程/TTS/通知/离线特征库/动态沙箱=不支持）、边界声明（沙箱不执行样本、响应默认模拟、AI 可降级、非 Linux 模拟）、文档链接、开源致谢。 |
| `*` | 404 | 公开 | "路径不存在" + 返回控制台/大屏。 |

**页面清单合计**：大屏 4 屏（+登录共用）；控制台路由 26 条：`/login`、`/change-password`、`/dashboard`、`/capture`、`/detection`、`/events`、`/events/:id`、`/alerts`、`/alerts/:id`、`/search`、`/assets`、`/assets/:id`、`/intel`、`/ai`、`/reports`、`/response`、`/notifications`、`/logs`、`/distributed`、`/network`、`/system`、`/system/host`、`/system/users`、`/system/audit`、`/about`、`*`（404）。若 t17 将播报独立为 `/broadcasts`，须在 OWNERSHIP.md 登记为上述路由的别名。

## 8. 分层规范与关键交互

### 8.1 权限门控

- 路由元数据 `meta: { roles: ['admin'], title, nav }`；未登录 → `/login?next=`；已登录但角色不足 → 显示 `ForbiddenPage`（"当前角色 {role} 无权访问该页面，需要 {required}"），**不静默重定向**，保留导航项但置灰并加锁图标。仅隐藏按钮不足以作为安全边界——后端仍校验（§API 21.1），前端 403 时 toast + 行内提示。
- 按钮级：无权限的操作按钮**禁用并 tooltip 说明所需角色**（不隐藏，便于用户理解与求助）；仅对真正危险且无意义暴露的操作（如 viewer 看到"新建规则"）可隐藏。演示模式（`features.demo_mode`）下 live 采集/真实响应入口以说明条替代。
- 非 Linux 环境：服务重启、主机重启、网络应用、网卡 L3、DNS 应用、响应动作（isolate/restore）等按钮可点击，但操作前提示"当前平台不支持，将模拟执行"；返回 `simulated:true/executed:false` 的 toast 使用信息色（不是成功绿）并附"已模拟"徽标。

### 8.2 确认令牌流程（X-Confirm-Token）

适用：服务重启、主机重启、网络应用（网卡 L3、路由、DNS）、真实响应动作（isolate_host/restore_host 的创建或批准时）。前端统一封装 `useConfirmedAction`：
1. 用户点击操作 → 打开 `TjConfirmDialog` 展示动作摘要（动作名、目标、是否真实执行/模拟、影响范围）。
2. 若后端返回 428 `CONFIRMATION_REQUIRED` 或预检需要令牌：弹窗内出现"获取确认令牌"步骤——用户点击（或自动）调用 `POST /system/confirmations {action, target, purpose:"ui:"+action`}`（需 admin）→ 显示令牌有效期倒计时（默认 120s）与"确认执行"按钮；非 admin 直接提示"需要管理员签发确认令牌"。
3. 确认 → 带 `X-Confirm-Token` 重放原请求；成功关闭弹窗并展示结果（simulated 结果给信息态、202 给"已提交，稍后生效"、200 成功）。
4. 失败处理：428 `details.reason` ∈ `expired` → 提示重新获取令牌；`used`/`invalid`/`missing` → 同上；`mismatch`（422）→ 提示动作/目标不匹配（多为并发变更导致，刷新后重试）；令牌过期自动禁用"确认执行"并给"重新获取"。
5. 弹窗不自动重试、遮罩不关闭；Esc 可关闭，关闭即作废 UI 计数（令牌仍可能有效至过期，按单次使用原则不被误用）。

### 8.3 模拟/降级标识的呈现（强制）

- 任何返回 `is_simulated=true` 或 `simulated=true` 的实体：列表状态列显示 `SimBadge`（紫 "模拟"），详情顶部 `TjBanner`"该操作在模拟模式下执行，未下发到真实设备/系统"；响应动作 `dry_run=true` 加 "演练" 标签。
- AI 生成内容 `is_fallback=true`：`FallbackBadge`（"本地降级"）+ 说明"远程 AI 不可用，由本地规则引擎生成，仅供参考"；远程生成显示 provider/model 小字。
- 情报查询 `degraded=true`：结果卡顶部橙色 Banner"部分情报源不可用，结果为本地与可用来源的合并"；GeoIP `geo_source="demo_seed"`：地图角标"演示地理数据"；`demo_mode` 为真时控制台顶部常驻细条（金）"演示模式 · 数据为合成/模拟"；WS 断开：顶部细条（橙）"实时连接已断开，正在重连…"并暂停依赖 WS 的"实时"动画，轮询兜底。

### 8.4 列表页统一模式

URL 状态：`?q=&filters=&page=&page_size=&sort=` 同步（刷新/回退保留）；请求竞态用 AbortController 取消旧请求；加载用骨架屏（首次）或表格顶部细进度条（翻页/刷新）；空态区分"无数据"与"无匹配筛选（提供清除筛选）"；错误态展示错误码/request_id 与重试；批量操作栏在选中后浮于表头下方；危险批量操作二次确认；操作成功统一刷新当前页数据（或按返回做局部更新）。

## 9. 图表规范（ECharts 5，按需引入，自定义主题 `frontend/src/charts/theme.ts`）

所有图表：透明背景、网格线 `--tj-line-1`（仅横线）、坐标轴文字 `--tj-text-3` 11px、图例在顶部右侧小方块、tooltip 深色底 + 1px 边 + 等宽数值、禁用默认动画（大屏入场可用 400ms 一次性的 easeOutCubic 生长，数据刷新不做重绘动画；`prefers-reduced-motion` 时全关）。数值轴自动单位（K/M），空数据显示"暂无数据"文字（不是空白画布）。图表容器须 `ResizeObserver` 自适应；大屏按画布缩放即可。

1. **趋势/面积图**：线 1.5px、面积渐隐至 8% 透明（天青）；告警趋势按严重级堆叠时用严重级色序；时间桶由 API 决定（1h/6h→5min；24h→1h；7d→6h；30d→1d），x 轴按本地时区显示。
2. **严重级分布**：环形图（内外径 62%/82%），中心显示总数与"告警"小字；图例带数量与百分比；点击扇区跳转 /alerts?severity=…&start=&end=。
3. **Top N 排行**（攻击源/类型/资产/国家）：水平条形图（左标签可截断+tooltip 全称，条末端显示数值），或大屏用自行绘制的排名列表（更易读）；点击跳转检索/详情。
4. **攻击链图 `AttackChainGraph`**：ECharts `graph`（layout: none 或 force-lite，按时间/阶段分层布局在数据缺失时兜底），节点形状按 kind：alert=六边形、asset=圆角矩形、flow=菱形、dns/tls=圆、file=文档图标点、ip=圆、log=方、ioc=三角、action=盾形；颜色按 Kill Chain 阶段色（同严重级色序按阶段映射：recon 钴蓝、initial_access 金、execution 橙、persistence 紫、privilege_escalation 橙红、lateral_movement 天青、command_and_control 朱砂、exfiltration 朱砂深、impact 朱砂、unknown 灰蓝）；节点大小 28–56 按 confidence/告警严重级；边带方向箭头与 tiny 标签（relation）；inferred 节点用虚线描边 + 标注"推断"；点击节点高亮相邻并打开右侧证据面板（节点 evidence、关联告警/资产/文件等），点击边显示证据；支持缩放/拖拽/重置视图/导出 PNG（可选）；可切换布局（分层/力导向）与"仅显示关键路径"（默认显示全部节点，节点上限由数据决定，超过 200 时提示）。图例：阶段色带。 
5. **网络拓扑 `TopologyGraph`**：asset 节点、probe 节点（菱形或探针图标）、外部 ip 节点（灰色小点）；节点风险分数决定外圈色环与尺寸；边粗细按流量字节（对数）；攻击边（关联告警且高危）为朱砂虚线流动（仅 1 处动效），hover 高亮并显示互访流量/告警数；点击资产节点打开资产摘要抽屉，双击跳转资产页。节点数上限默认 80（API limit ≤200），超出提示"仅显示高风险前 N 个节点"。
6. **地理态势 `GeoAttackMap`**：本地 GeoJSON 世界地图（简化 TopoJSON，~200KB 以内），离线可用；国家填充底色 `--tj-bg-3`、有攻击目标国家按告警数量天青深度着色；弧线从源经纬度到目的经纬度（朱砂表示攻击，天青表示异常外联），线宽按次数，脉冲点标记选中；不支持经纬度无记录的源（显示"未知来源 X 次"）；无演示/真实 GeoIP 时显示空态与引导（去 /system GeoIP 导入）而不是报错；数据 `points ≤ 200, arcs ≤ 100`；hover/tooltip：源→目的、次数、Top 类型、时间范围；点击国家筛选可见 Top 列表。
7. **小图（sparkline）**：无坐标轴、线 1px、无 tooltip（或仅终点值）、高度 28–32；用于资产画像/KPI 卡背景趋势。
8. **实时更新**：WS 到达时更新数据源并 `setOption(notMerge:false)` 局部合并；对高频 stats.tick（5s）只更新数字与顶部脉冲，不重绘大图；大屏 15s 软刷新兜底。
9. **导出/下钻**：图表右上角可给"查看数据/下钻"链接（跳到对应列表页带筛选）；不在 v1 强制导出图片。

## 10. 播报组件（`BroadcastPlayer`）

**目标**：大屏/控制台把高危告警用语音+文字播报出来。**边界**：服务端不做 TTS 合成、不推音频流；由浏览器 Web Speech API（`window.speechSynthesis`）或提示音（Web Audio）完成，受浏览器自动播放策略限制（需一次用户手势解锁）。不支持 `speechSynthesis` 的浏览器回退为文字弹幕 + 提示音。

- **位置**：登录后全局挂载（大屏与控制台布局各一个实例，同一时刻仅一个有效）；控制台右下角悬浮"播报"按钮（未读数角标）+ 展开面板（当前播报、队列、历史最近 10 条、静音开关、音量、语速、模式说明、声音偏好仅在浏览器可用时列出中文语音）。
- **队列轮询与唤醒**：挂载后立即拉 `GET /broadcasts/queue`，每 10s 轮询（或收到 WS `broadcast.created`/`broadcast.updated` 时立即拉取）；按服务端顺序（priority + created_at）取队首待播项；播放前先 `ack status="queued"`；开始播放 `ack status="spoken"`（带 duration_seconds，测得的播放时长）；播放失败/用户取消 → `ack status="suppressed"`（reason="tts_failed"/"user_skipped"）。同一广播只播一次（组件内记录已播 id，多标签页时以先播放者 ack 为准，后到者收到 spoken 状态后不再播）。
- **优先级与打断**：urgent 广播若正在播 normal，则先 `suppress`（reason="preempted"）当前项再播 urgent；high 不打断 normal；队列切换带 200ms 过渡。
- **声音**：`mode="tts"` 用 `speechSynthesis.speak(new SpeechSynthesisUtterance(tts_text || text))`，语言 `zh-CN`，rate 0.95–1.05；`mode="text"` 仅顶部横幅/队列面板文字；`mode="chime"` 仅用 Web Audio 合成两声提示音（短促 880Hz/1320Hz，不依赖音频文件）。设置 `broadcast.tts_enabled=false` 时忽略 tts 模式只显示文字；浏览器静音/未解锁时显示"点击开启声音"提示（不自动反复弹）。
- **视觉**：播放时页面顶部出现播报条（优先级色：urgent 朱砂、high 橙、normal 天青、low 灰蓝），显示文本、优先级、来源（事件链接）；3s 后收起为浮标但继续 TTS。首次用户手势（点击/按键）时解锁音频并提示"播报已启用"（一次）。
- **静默**：页面提供"静音（本机）"开关（localStorage，仅本机）；服务端静默由 broadcast.quiet_hours / 手动 suppress 控制；**约定：本机静音只跳过音频，仍 ack queued→spoken（duration_seconds=0）并显示文字**；若用户显式"跳过"则 ack suppressed（reason="user_skipped"）。
- **与通知的区别**：渠道通知（企微/飞书/钉钉/webhook/邮件）由服务端发送，前端只在通知中心/投递记录中查看；播报（broadcasts）是站内语音/文字队列。

## 11. 状态、反馈与文案

- **加载**：首次进入页面用骨架屏（对应真实布局）；按钮 loading 保留宽度；表格翻页用顶部 2px 进度条；>400ms 的请求显示 loading（避免闪烁）；生成类操作（AI 研判/报告/升级/PCAP 提取）显示进行中态与"通常需要 X 秒"提示，不可重复提交。
- **空/错/无权限**：三个不同组件，文案明确下一步。错误展示 `error.code`、`error.message`、`request_id`（可复制，便于排查）；网络错误单独提示"无法连接服务器"。
- **文案语气**：简洁、动词开头、面向结果；中文为主，技术术语/标准名用英文（TLS、JA3、MITRE ATT&CK、PCAP、BPF、Syslog、CEF）；错误文案说清楚"发生了什么 + 怎么解决"（如"该响应动作不在待审批状态，可能已被其他管理员处理，请刷新"）。
- **时间与数字**：见 §3；相对时间（"3 分钟前"）用于动态流，悬停显示绝对时间；大屏时钟每秒更新，使用 `site.timezone`（默认 Asia/Shanghai）显示，同时标注时区缩写。
- **Toast 与轮询**：同一操作不重复 toast；后台任务（升级、提取、报告）完成后 toast + 可选跳转。

## 12. 无障碍与质量门槛

- 对比度：正文 `--tj-text-1/2` 在 `--tj-bg-1/2/3` 上 ≥ 4.5:1；辅助文字 ≥ 3:1 仅用于非关键信息；状态不只用颜色区分（配图标/文案/徽标）。焦点可见（2px 天青 focus-visible 环），键盘可达所有交互（Modal focus trap、Esc 关闭、Enter 提交）；表格行可键盘聚焦打开详情（Enter）。
- 表单：label 与控件关联、错误 `aria-invalid` + `aria-describedby`；必填标识；图标按钮带 `aria-label`。
- 动效：仅保留有意义的（加载旋转、断线指示、大屏一处主视觉、弹窗 150ms 淡入/上移 4px）；遵守 `prefers-reduced-motion`；不自动播放闪烁告警。
- 大屏可读性：正文 ≥14px、KPI ≥40px（1920 画布）；对比度满足远距观看；色彩不足时靠布局层级区分。
- 质量门槛（t19 视觉走查清单）：所有路由可直达且无控制台错误；每页有加载/空/错误态；破坏性操作有确认与结果反馈；模拟/降级/待审批徽标处处可见；无外部网络请求（字体/CDN/瓦片）；1366×768 与 1920×1080 布局不破；键盘可完成登录→检索→告警研判→响应创建的主链路。

## 13. 前端工程约定（与 t3 对齐）

- 目录：`frontend/src/{app,layouts,pages,components,charts,api,realtime,stores,hooks,styles,utils,types}`；API 客户端统一封装 `api/client.ts`（自动附带 Authorization、X-Request-ID 透传、401 时 refresh 单飞重试一次、错误标准化为 `ApiError{code,message,details,requestId,status}`、422 字段错误映射到表单、428 冒泡给确认流程）。
- 状态：TanStack Query（服务端状态、缓存键含查询参数）、Zustand（UI 偏好：侧栏折叠、播报静音、主题密度、WS 连接态）。WS 单例事件分发按 topic 订阅；重连策略按 API.md §19.4。
- 样式：Tailwind + CSS 变量；禁止内联裸色值；组件库放 `components/ui`（Tj 前缀）；领域组件放 `components/domain`；图标统一 `lucide-react`。
- 测试：关键逻辑（API 客户端错误处理、useConfirmedAction、广播队列、权限门控）用 Vitest；不改动本设计规范中的 token 名称与语义；新增 token 须同步本文件 §2。
- 版本：`package.json` 版本与 `backend/app/__init__.py` 的 `__version__` 同步（v1.0.0 交付时）。

---


---

## 14. 多主题风格体系与外观偏好（T45）

> 实现：`frontend/src/lib/appearance.ts`、`frontend/src/stores/appearance.ts`、`frontend/src/styles/tokens.css`、`frontend/public/theme-init.js`、`frontend/src/pages/account/AccountAppearancePage.tsx`。UI_QA.md 的 T19 基线仍以默认主题「玄青曜黑」为准；本节是后续多主题扩展的唯一说明。

### 14.1 四套主题预设

| id | 名称 | 模式 | 基底/主强调/次强调/告警 | 定位 |
| --- | --- | --- | --- | --- |
| `xuanqing` | 玄青曜黑（默认） | dark | `#070c15` / `#2fb6d9` / `#d6b468` / `#e0503c` | 墨蓝玄夜为底，天青与鎏金描线，东方赛博指挥台默认风格 |
| `haoyue` | 皓月霜白 | light | `#eef2f7` / `#0b7695` / `#916417` / `#c23b2b` | 霜白纸面与深青墨线，适合明亮环境、打印审阅与长时间值守 |
| `liujin` | 鎏金玄夜 | dark | `#0a0805` / `#dba63e` / `#f2d58f` / `#d9573c` | 乌金底色配琥珀鎏金高光，暖调厚重，突出告警与关键指标 |
| `qinglan` | 青岚碧影 | dark | `#04110f` / `#3ec6a8` / `#d8c37e` / `#e0604c` | 冷翠碧潭底色与青玉高光，清冷通透，适合全天候态势大屏 |

- 四套主题在 `src/styles/tokens.css` 中各定义同一组 58 个语义变量（`--tj-bg-0..4`、`--tj-text-1..4`、`--tj-cyan-*`、`--tj-gold-*`、`--tj-cinnabar-*`、`--tj-sev-*`、`--tj-chart-1..8`、`--tj-chart-grid`、`--tj-chart-tooltip-*`、`--tj-line-*`、`--tj-on-accent/on-gold/on-ok`、`--tj-focus-ring`、`--tj-shadow-color`、`--tj-alert-ring*`、`--tj-input-bg`、`--tj-modal-border`、`--tj-skeleton-*` 等）。所有页面、弹层、图表与态势大屏都必须走这些变量。
- 历史短名（`--tj-ink-1..4`、`--tj-gold`、`--tj-cinnabar`）在 `:root` 保留兼容别名，分别映射到当前主题的 `--tj-text-*`、`--tj-gold-500`、`--tj-cinnabar-500`。
- `html` 根节点标记：`data-theme`（实际主题 id）、`data-theme-preset`（用户所选预设）、`data-theme-appearance="auto|manual"`、`data-theme-mode="dark|light"`、`data-density="comfortable|compact"`、`data-font-scale="small|standard|large"`、`data-reduce-motion="true|false"`；同时更新 `style.colorScheme`、`<html class="dark|light">`、`<meta name="theme-color">` 与 `<meta name="color-scheme">`。

### 14.2 偏好、持久化与防闪烁

- 偏好存于 `localStorage["tj.ui.appearance"]`，结构 `{ preset, followSystem, density, fontScale, reduceMotion }`；逐字段校验，非法或缺失字段回退默认值（`xuanqing` / 舒适 / 标准 / 减少动效关闭 / 不跟随系统），不因一个坏字段丢失其它合法字段。偏好是浏览器本地设置，不写入服务端、不跨设备同步。
- 跟随系统（`followSystem=true`）：系统浅色 → 解析为 `haoyue`；系统深色 → 若所选预设为 `haoyue` 则回升为 `xuanqing`，否则保留所选深色预设。用户手动点选任一主题卡即退出跟随（`followSystem=false`）。
- 跨标签页同步：监听 `window.storage`，仅当 key 为 `tj.ui.appearance` 或 `key===null` 时重同步 store；`matchMedia("(prefers-color-scheme: dark)")` 与 `matchMedia("(prefers-reduced-motion: reduce)")` 变化也即时更新。
- 防闪烁预应用：`frontend/index.html` 的 `<head>` 中先加载同源外部脚本 `/theme-init.js`（`frontend/public/theme-init.js`），在 React/CSS 挂载前同步读取 localStorage 并设置上述 `data-*` 与 meta。脚本与解析规则同 `appearance.ts` 保持一致；不使用内联脚本，满足 CSP `script-src 'self'`，不依赖任何外网/CDN。
- 主题切换过渡：`applyAppearance(..., { transition: true })` 在非减少动效时给 `<html>` 加 `tj-theme-switching` 约 280ms，仅过渡颜色类属性，不触发布局抖动；`data-reduce-motion="true"` 或系统 `prefers-reduced-motion: reduce` 时，`base.css` 将所有动画/过渡时长压到 0.001ms 并关闭过渡。

### 14.3 入口与交互

- **登录页**右上角「界面风格」胶囊（`ThemeQuickSwitch`，`data-testid="login-theme-quick"` / 色板按钮 `login-theme-{id}`）：未登录即可切主题，无需刷新。
- **控制台顶栏** Palette 按钮（`data-testid="appearance-menu-trigger"`）打开 `AppearanceMenu`：4 个主题 radio（`appearance-radio-{id}`）、跟随系统复选（`appearance-follow-system`）、「外观与风格设置…」入口。
- **用户菜单**与账户安全页入口均可进入 `/account/appearance`（隐藏路由，`viewer` 及以上）。
- **外观与风格页** `AccountAppearancePage`：主题卡为 `role="radiogroup"` + `role="radio"`，支持方向键 / Home / End 切换与 `aria-checked`，每卡带迷你界面预览；「显示与动效」含跟随系统（`role="switch"`）、密度（舒适 / 紧凑）、字号（小 94% / 标准 100% / 大 108%）、减少动效（`role="switch"`），右侧实时预览与当前外观状态摘要，顶部「恢复默认」。
- **登录页之外的所有页面**共享同一 store：切换主题不刷新页面，已打开图表即时重绘；大屏（`/screen/*`）在浏览器存储事件或系统偏好变化时同样无刷新联动。

### 14.4 图表与组件联动

- ECharts 统一主题在 `frontend/src/charts/theme.ts`，颜色解析在 `frontend/src/charts/cssColor.ts`：CSS 变量通过隐藏探针 `getComputedStyle` 解析为实际色值并缓存，**探针强制 `transition:none!important`**，避免主题切换过渡期间读到中间态颜色并写入图表配置。
- `EChart` 订阅 `useAppearanceStore(s => s.themeVersion)`：主题/模式/密度/字号/减少动效变化时对已有 option 重新解析变量并 `setOption`，不重建图表实例；所有 `CHART_*` 常量与页面内联 ECharts 配置均使用 `var(--tj-*)` 或 `color-mix(in srgb, var(--tj-*) N%, transparent)`。
- 图表画布随主题变化：实测同一 Dashboard 无刷新切换四主题时 canvas 平均色依次变化（玄青青蓝、鎏金琥珀、青岚青玉、皓月深青）；大屏 `/screen/overview` 与主机监控 `/system/host` 五张图表同样随主题实时重绘。
- 仅保留的硬编码例外：SVG 二维码黑白对比（`#ffffff`/`#0b1420`，保证扫码可读）、登录页遮罩黑色、图表解析器的 rgba 回退模板与主题预设色板本身（用于选择器预览）。
- 组件约定：`Switch` 已支持透传 `data-testid`；主题化后 Button/Tag/Checkbox/BrandMark/SeverityBadge/KillChainRibbon 等使用 `on-accent`、`on-gold`、`on-ok` 与 `var(--tj-*)`，不再写死墨蓝/天青 hex。

### 14.5 验证记录（2026-12-15）

- `npx tsc --noEmit` exit 0；`npx vitest run` 18 文件 / 177 用例全绿（新增 `src/lib/appearance.test.ts` 14 例：预设与差异、非法值回退、localStorage 往返、auto 解析、DOM/meta 写入、store 动作与 `themeVersion`、`initAppearance` storage 与 media 监听）；`rm -rf dist && npm run build` exit 0。
- 实测主题切换无刷新（保留页面内 marker）、刷新后持久化、跟随系统、减少动效（动画 1s → 0.001ms）、键盘方向键/Home/End 切主题、恢复默认禁用态、跨标签 storage 同步、大屏/主机监控图表 canvas 颜色随主题变化。
- 视口：登录页、总览、外观页、`/dashboard`、四块大屏、主机监控、GeoIP 页在 1366×768 / 1440×900 / 1920×1080 下 `documentElement` 横向溢出为 0；无 `role=alert` 运行错误。
- 截图归档：`output/capture/t45-theme-*.png` 与 `output/capture/t45-theme-screen-*.png`（登录页四主题、Dashboard 四主题即时切换、外观页 3 视口、四块大屏、主机监控、GeoIP、跨标签同步等）。

*配套文档：docs/API.md（接口契约）、docs/ARCHITECTURE.md（总体架构）、docs/OWNERSHIP.md（目录与归属）。*
