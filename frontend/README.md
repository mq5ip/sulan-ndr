# 溯澜 NDR · 前端（frontend/）

> 流量分析追踪威胁检测系统 · 指挥控制台 + 态势大屏  
> 视觉方向：**玄青曜黑 × 东方赛博**——深墨蓝底、天青主色、鎏金点睛、朱砂示警；星图罗盘、细网格、玻璃拟态面板、金色 L 角标、告警脉冲。无外部 CDN / 字体 / 图标 / 地图瓦片依赖，完全离线可用。

本目录属于 **T3 前端工程、设计系统、登录与路由壳层** 的交付物：所有控制台页面与 4 块大屏已建立**可构建的占位页**，由后续前端任务（T15 大屏、T16 监控/分析页、T17 智能/运维页）直接替换页面文件；路由表、导航、权限、布局、主题、组件、API/WS 基础设施均已就绪并可复用。

---

## 1. 技术栈

| 层 | 选型 |
| --- | --- |
| 构建 | Vite 6 + TypeScript 5.9（strict）+ React 18 |
| 样式 | Tailwind CSS 3.4（颜色/字号/圆角/动画全部映射到 CSS 变量 token）+ 少量分层组件类 |
| 路由 | React Router 6（`createBrowserRouter`，数据路由） |
| 服务端状态 | TanStack Query 5（自动重试策略、15s 软刷新） |
| 表格 | TanStack Table 8（服务端/客户端分页、排序、列显隐、首列固定、行展开） |
| UI 状态 | Zustand 5（侧栏折叠、播报静音、命令面板、告警抽屉）+ localStorage 持久化 |
| 图表 | ECharts 5（按需注册 + 自定义「墨鉴」主题 + 统一暗色 tooltip） |
| 原语组件 | Radix UI（Dialog / DropdownMenu / Popover / Tabs / Tooltip / Checkbox / Switch） |
| 图标 | lucide-react（本地打包） |
| 测试 | Vitest 3 + jsdom + @testing-library/react |

包管理器：**npm**（仓库提供 `package-lock.json`，不使用 pnpm）。版本号 `1.0.0` 与后端 `backend/app/__init__.py` 的 `__version__` 由 `src/lib/version.test.ts` 自动校验。

---

## 2. 快速开始

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 ，/api、/ws、/health、/version 代理到 127.0.0.1:8000
npm run build      # tsc --noEmit && vite build → dist/
npm run preview    # 本地预览 dist（注意：preview 不代理 API，仅用于纯静态检查）
npm test           # vitest run（13 个测试文件 / 88 用例）
npm run typecheck  # tsc --noEmit
```

后端需先启动（`python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`）。开发代理见 `vite.config.ts`：

| 路径 | 目标 |
| --- | --- |
| `/api`（含 `/api/v1/ws` WebSocket） | `http://127.0.0.1:8000`（`ws: true`） |
| `/ws` | `ws://127.0.0.1:8000` |
| `/health`、`/version` | `http://127.0.0.1:8000` |

### 环境变量

| 变量 | 说明 |
| --- | --- |
| `VITE_DEMO_HINT` | `.env.development` 中为 `true`：后端 `/health` 未返回 `demo_mode` 时，在登录页显示演示账号提示（仅开发模式生效）。 |
| `VITE_API_BASE` | 预留（当前代码固定 `/api/v1`，由 nginx/代理同源转发；如需跨源部署请修改 `src/api/client.ts` 的 `API_BASE`）。 |

> 关于页「运行能力与安全开关」来自 `GET /api/v1/system/info`。若后端尚未注册该接口（当前 T2 阶段仅 auth/response/system 部分路由），页面会显示降级 Banner；顶栏告警计数、播报队列、登录页 health 探测同样**静默降级**，不会阻塞壳层与登录。

---

## 3. 目录结构

```
frontend/
├── index.html                 入口 HTML（lang=zh-CN，离线 favicon）
├── nginx.conf                 生产 nginx 示例（块级片段：map + upstream + server）
├── vite.config.ts             别名 @、开发代理、分包（react / echarts / query）、vitest 配置
├── tailwind.config.js         token → Tailwind 映射、字体、动画 keyframes（qpop、脉冲、扫描、ticker）
├── src/
│   ├── main.tsx               ReactDOM.createRoot + StrictMode + 全局样式
│   ├── router.tsx             createBrowserRouter 路由装配（公开/守卫/AppLayout/ScreenLayout/404）
│   ├── api/
│   │   ├── client.ts          fetch 封装：Bearer、X-Request-ID、401 单飞刷新重放、ApiError、428 透传
│   │   ├── session.ts         localStorage tokenStore + 会话事件（expired / password_required / refreshed）
│   │   ├── auth.ts            /auth/login|me|logout|change-password
│   │   ├── system.ts          /health、/version（根路径）、/system/info|services|settings|confirmations
│   │   └── alerts.ts          /alerts 列表、/broadcasts/queue
│   ├── realtime/
│   │   ├── ws.ts              WS 单例：token 握手、25s ping、指数退避+抖动、4401 刷新重连、事件分发
│   │   └── hooks.ts           useWsStatus / useWsEvent
│   ├── stores/                auth（bootstrap 单飞）、ui（侧栏/播报/面板）、toast
│   ├── hooks/                 useUrlParam/useUrlNumber/useTabParam/useDrawerParam、useMediaQuery、useConfirmedAction、useSystemInfo、useAlertsCenter、useDocumentTitle
│   ├── app/
│   │   ├── routes.tsx         路由元数据单一来源（NAV_GROUPS、screenNavRoutes、consoleNavRoutes、allRoutes、findRoute/resolveActiveNav）
│   │   ├── guards.tsx         AuthGate / PublicOnly / RequireRole
│   │   ├── App.tsx            QueryClientProvider + TooltipProvider + SessionBootstrap + RealtimeBridge + RouterProvider + Toaster
│   │   ├── queryClient.ts     重试策略（4xx/428 不重试）
│   │   └── RealtimeBridge.tsx 登录后启动 WS；alert.* / broadcast.* 事件失效对应查询；重连后全量失效
│   ├── layouts/
│   │   ├── AppLayout.tsx      侧栏 232/64 + 顶栏 56 + 内容区（padding 24）+ 移动抽屉 + 演示/WS 细条
│   │   ├── ScreenLayout.tsx   1920×1080 固定画布等比缩放 + 顶栏 72 + 底栏 40 + 15s 软刷新
│   │   ├── AuthLayout.tsx     登录/改密/403 使用的星空网格背景
│   │   └── app/               AppSidebar、AppTopbar（WS 灯/语音开关/播报/告警/用户菜单）、CommandPalette、AlertCenterDrawer
│   ├── components/
│   │   ├── BrandMark.tsx      CompassMark（罗盘标）+ StarCompass（登录页星图罗盘，SVG 动画）
│   │   ├── PageErrorBoundary.tsx
│   │   ├── ui/                通用组件（见 §5）
│   │   └── domain/            领域组件（见 §5）
│   ├── charts/                ECharts 主题与封装（见 §6）
│   ├── pages/                 登录、改密、错误页、关于页 + 各业务占位页（见 §4）
│   ├── styles/
│   │   ├── index.css          @import tokens/base + @tailwind 三层 + 工具类
│   │   ├── tokens.css         --tj-* 设计变量（颜色/字体/圆角/z-index）
│   │   └── base.css           @layer base 重置 + @layer components 玻璃/角标/网格/扫描线/ticker + Radix 动画
│   ├── lib/                   cn、format、permissions、password、search、backoff、storage、version
│   ├── types/api.ts           与 docs/API.md 对齐的 TS 类型
│   └── test/setup.ts          jsdom shim（matchMedia / ResizeObserver / pointer capture）
└── dist/                      构建产物（git 忽略）
```

---

## 4. 路由、导航与权限

路由元数据全部集中在 `src/app/routes.tsx`，**导航顺序 = 路由表顺序**，侧栏分组与路由共用同一份定义。

### 4.1 路由矩阵

| 分组 | 路径 | 页面 | 最低角色 | 布局 |
| --- | --- | --- | --- | --- |
| 态势大屏 | `/screen/overview` | 态势总览 | viewer | ScreenLayout |
| 态势大屏 | `/screen/topology` | 网络拓扑 | viewer | ScreenLayout |
| 态势大屏 | `/screen/geo` | 地理态势 | viewer | ScreenLayout |
| 态势大屏 | `/screen/attack-chain` | 攻击链 | viewer | ScreenLayout |
| — | `/login` | 登录 | 公开 | 独立（AuthLayout） |
| — | `/change-password` | 修改密码 | 已登录 | 独立（不可跳过） |
| 监测作战 | `/dashboard` | 总览 | viewer | AppLayout |
| 监测作战 | `/capture` | 采集与解析 | viewer | AppLayout |
| 监测作战 | `/detection` | 检测引擎与规则 | viewer | AppLayout |
| 监测作战 | `/events` `/events/:id` | 事件工作台 / 事件详情（隐藏） | viewer | AppLayout |
| 监测作战 | `/alerts` `/alerts/:id` | 告警中心 / 告警详情（隐藏） | viewer | AppLayout |
| 分析与智能 | `/search` | 全流量回溯 | viewer | AppLayout |
| 分析与智能 | `/assets` `/assets/:id` | 资产 / 资产画像（隐藏） | viewer | AppLayout |
| 分析与智能 | `/intel` | 威胁情报 | viewer | AppLayout |
| 分析与智能 | `/ai` | AI 助手 | viewer | AppLayout |
| 分析与智能 | `/reports` | 报告中心 | viewer | AppLayout |
| 响应与协同 | `/response` | 响应处置 | viewer | AppLayout |
| 响应与协同 | `/notifications` | 通知与播报 | viewer | AppLayout |
| 平台运维 | `/logs` | 日志接入 | viewer | AppLayout |
| 平台运维 | `/distributed` | 分布式探针 | viewer | AppLayout |
| 平台运维 | `/network` | 网络配置 | viewer | AppLayout |
| 平台运维 | `/system` | 系统设置（读 viewer / 写 admin） | viewer | AppLayout |
| 平台运维 | `/system/users` | 用户与令牌 | **admin** | AppLayout |
| 平台运维 | `/system/audit` | 审计日志 | **admin** | AppLayout |
| 平台运维 | `/about` | 关于 | viewer | AppLayout |
| — | `/broadcasts` | 重定向 → `/notifications?tab=broadcasts` | — | — |
| — | `*` | 404（公开） | 公开 | AuthLayout |

- 权限模型：角色等级 `viewer(1) < analyst(2) < admin(3)`，`RouteDef.minRole` 为**最低角色**（`hasRole`）。当前仅 `/system/users` 与 `/system/audit` 需要 admin；`/system` 页面 viewer 可读、写操作由页面内的 admin 判定控制。
- 未登录访问受保护路由 → `/login?next=<pathname+search>`；登录 / 刷新成功后按 `sanitizeNext` 回跳（仅接受站内绝对路径，拒绝 `//`、`/login` 等）。
- 角色不足 → **原地渲染 ForbiddenPage**（不静默跳转）：文案「当前角色 {角色中文}（{role}）无权访问该页面，需要 {最低角色中文}（{minRole}）及以上权限。」；侧栏对应项保留但**置灰 + 锁图标**，点击仍可进入并看到 403 说明。
- `must_change_password=true` 的账号登录后强制进入 `/change-password`（不可跳过，后端也会对其它接口返回 403 `PASSWORD_CHANGE_REQUIRED`）。改密成功后清空本地会话并要求重新登录。
- 角色**不匹配**的按钮：业务页应使用 `disabled` + Tooltip 说明（由 T16/T17 页面实现；`hasRole` / `roleLabel` 已导出）。

### 4.2 占位页替换约定（给 T15 / T16 / T17）

每个占位页是独立文件、默认导出 React 组件，路由表只引用文件，不改路由配置即可替换：

| 任务 | 替换目录 / 文件 |
| --- | --- |
| T15 大屏 | `src/pages/screen/{OverviewPage,TopologyPage,GeoPage,AttackChainPage}.tsx`（`PlaceholderScreen` 可删除或保留参考） |
| T16 监控与分析 | `src/pages/{dashboard,capture,detection,events,alerts,search,assets,intel}/` |
| T17 智能与运维 | `src/pages/{ai,reports,response,notifications,logs,distributed,network,system,about}/`（`about/AboutPage.tsx` 已是真实页面，可继续使用或扩展） |

页面组件直接返回内容即可：布局（AppLayout 的 padding / 滚动容器 / 淡入动画 / PageErrorBoundary、ScreenLayout 的 1080p 画布）已由 `Outlet` 外层提供。

**大屏重要约定**：`ScreenLayout` 每 15s 用 `invalidateQueries` 失效 key 前缀以 `screen`、`stats`、`alerts`、`incidents`、`dashboard` 开头的查询（页面不可见时跳过）；大屏页面所有数据查询的 queryKey 请以 `'screen'`（或 `'stats'`）开头，例如 `['screen','overview','trend']`，即可自动接入软刷新，无需自己写 setInterval。大屏正文使用 `text-screen-*` 字号（最小 14px）。

---

## 5. 设计系统与组件

### 5.1 Token（`src/styles/tokens.css` → `tailwind.config.js`）

- **背景**：`bg-0 #070C15` → `bg-4 #1E3050`；**线**：`line-1 / line-2 / line-gold`；`scrim` 遮罩。
- **文字**：`ink-1 #E8F1FA`（主）→ `ink-4 #4A5B72`（弱）。
- **主色**：`cyan-500 #2FB6D9` / `cyan-400 #55CDEB` / `cyan-700 #1B7E9C` / `cyan-soft`；**点缀**：`gold-500 #D6B468` / `gold-soft`；**示警**：`cinnabar-500 #E0503C` / `cinnabar-600` / `cinnabar-soft`。
- **严重级**：`sev-critical #E0503C` / `sev-high #F08A3C` / `sev-medium #D6B468` / `sev-low #4C9BE8` / `sev-info #7E93AB`。
- **状态**：`ok #3FBF8F`、`warn #E0A63C`、`danger #E0503C`、`simulated #9B7BE0`。
- **图表固定色序**：`#2FB6D9, #D6B468, #E0503C, #3FBF8F, #4C9BE8, #9B7BE0, #F08A3C, #7E93AB`（`--tj-chart-1..8`，`charts/theme.ts` 同步）。
- **字体**：`font-sans`（Noto Sans SC / PingFang SC / Microsoft YaHei…）；`font-display`（宋体衬线，仅用于大屏标题、登录品牌、攻击链标题，不用于控制台正文）；`font-mono`（JetBrains Mono / Consolas…，`.tj-nums` 数字等宽）。
- **字号 token**：`text-caption(11) / small(12) / body(13) / h2(16) / h1(20) / display(28) / kpi(30)`；大屏 `text-screen-small(14) / screen-body(16) / screen-h2(24) / screen-h1(32) / screen-display(44) / screen-kpi(40)`。
- **圆角**：`rounded-sm(3) / md(6) / lg(10)`；**层级**：`z-dropdown(100) / sticky(200) / drawer(300) / modal(400) / toast(500) / tooltip(600)`。
- **动画**：`animate-tj-fade-in`（200ms 路由/内容淡入）、`animate-tj-pop-in`（浮层，缩放无位移，用于命令面板/下拉菜单）、`animate-tj-fade-in-scale`（仅用于本身带 `-translate-x/y-1/2` 居中定位的 Modal）、`alert-pulse`、`dot-pulse`、`shimmer`、`spin-slow/reverse`、`scan`、`drift`、`marquee`。系统开启 `prefers-reduced-motion` 时全局关闭动画。
- **组件层工具类**（`base.css` `@layer components`）：`.tj-glass`（玻璃拟态）、`.tj-panel` / `.tj-panel-hover`、`.tj-corners`（金色 L 角标，内部放 `span.tj-corner-tr` + `span.tj-corner-bl`）、`.tj-nums`、`.tj-grid-bg`（48px 网格）、`.tj-scanline`、`.tj-marquee-track`（自动 40s 滚动，内含两份相同内容）、`.tj-glow-cyan`、`.tj-scroll`（细滚动条）。

### 5.2 样式使用注意事项（踩坑记录，务必遵守）

1. **透明度修饰**：Token 颜色是 `var(--tj-*)`，Tailwind 3.4 的 `bg-cyan-500/60` 这类斜杠修饰**不会生成任何 CSS**。需要透明度时请使用任意值：`bg-[color-mix(in_srgb,var(--tj-cyan-500)_16%,transparent)]`、`border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)]`。
2. **任意值颜色语法**：写文字/背景色时用 `text-[color:#04131C]`（而不是 `text-[#04131C]`），否则会被 tailwind-merge 当作字号处理。
3. **必须经过 `cn()`**：`@/lib/cn` 已用 `extendTailwindMerge` 注册了自定义字号 token；不要直接用 `twMerge` 或手工拼接会冲突的类（例如同时写两个字号或两个文字色）。
4. **base.css 必须保持分层**：重置与组件类分别位于 `@layer base` / `@layer components`，若写成未分层规则会压过 Tailwind utilities（曾导致主按钮文字颜色被覆盖）。
5. **入口样式**：`src/styles/index.css` 顶部必须保留 `@import './tokens.css'; @import './base.css';`（且位于 `@tailwind` 之前），否则所有 token 失效、界面退化为纯黑。
6. 动态拼接的 `col-span-${n}` 之类 Tailwind 不会生成，需静态枚举（`DescriptionList` 已用映射表处理）。
7. 浮层动画：居中 Modal 才用 `animate-tj-fade-in-scale`；其它定位（`left-1/2 -translate-x-1/2` 的 CommandPalette、Radix Popper 的 DropdownMenu）用 `animate-tj-pop-in`，否则会被 keyframe 里的 `translate(-50%,-50%)` 顶出视口。

### 5.3 通用组件（`src/components/ui`，统一导出）

| 组件 | 摘要 |
| --- | --- |
| `Button` / `IconButton` | variant primary（天青实底深色字）/secondary/ghost/danger/outline-danger；size sm 28 / md 32 / lg 36；`loading`；IconButton 必须传 `label`（aria-label + title） |
| `Field` `Input` `Textarea` `Select` `Checkbox` `Switch` `Radio` `Slider` | 高度 32 的表单控件；`invalid` 红边；Field 支持 `required`（★）、`error`、`hint` |
| `DateRangePicker` | 快捷区间 1h/6h/24h/7d/30d/90d + 自定义起止（本地时区→ISO）；校验「开始早于结束」与「最大 90 天」 |
| `Tag` / `Badge` / `SimBadge` / `FallbackBadge` / `PendingBadge` | 标签与计数；固定语义徽标「模拟」「本地降级」「待审批」 |
| `Tooltip` `TooltipProvider` | 200ms 延迟，深色气泡；App 根部已包 Provider |
| `CopyButton` | 复制成功变 Check 1.2s，`execCommand` 降级 |
| `DataTable` | 见 §5.4 |
| `FilterBar` | 筛选条容器：左侧筛选控件、右侧统计 + 刷新按钮；筛选状态配合 `useUrlParam` 写入 URL |
| `Modal` | Radix Dialog，最大宽度 sm 420 / md 640（默认）/ lg 860 / xl 1080；**点遮罩不关闭**，Esc 关闭 |
| `ConfirmDialog` | 危险操作二次确认：标题、目标对象、红色影响清单、动词按钮（非「确定」），支持 loading/error |
| `Drawer` | 右侧抽屉 480/640/820；支持 `headerExtra`、`footer`；深链用 `useDrawerParam()`（`?drawer=alert:123`） |
| `Tabs` | Radix Tabs，下划线激活态；配合 `useTabParam` |
| `Toaster` + `toast` | 右上角；success 3.5s / info 4s / warning 5s / error 常驻；同文案 800ms 去重；最多保留 5 条 |
| `Skeleton` / `SkeletonText` / `TableSkeleton` / `Spinner` | shimmer 加载骨架 |
| `EmptyState` | 空态（图标 + 标题 + 说明 + 操作） |
| `Banner` | sim（模拟）/ demo（金）/ readonly / ws（橙）/ fallback / info / danger / warn |
| `Progress` | 进度条，tone 与 size，可选标签 |
| `DescriptionList` | 键值描述列表，columns 1–4，支持等宽、可复制、跨整行 |
| `CodeBlock`（别名 `CodeViewer`） | 等宽 12px、可选行号、JSON 高亮、复制、最大高度 320 可滚动 |
| `Stat`（别名 `KpiTile`） | KPI 磁贴：底部 2px 状态色条、等宽大数字、delta/hint/loading |

**DataTable 要点**：列定义 `{id, header, accessor?, cell?, sortable?, align?, width?, defaultHidden?, hideable?}`；`serverPagination={{page,pageSize,total,onPageChange,onPageSizeChange}}` 时启用服务端分页（`sorting` + `onSortingChange` 为受控排序时切换为手动排序）；默认首列固定；提供 `selectedKeys`/`onSelectionChange` 即出现勾选列；`renderExpanded` 支持行展开；工具栏带列显隐 Popover；错误态展示「错误信息 + 重试」，空态区分「暂无数据」与自定义描述；分页条在右下角（共 N 条、每页 20/50/100/200、跳页）；`resetPageKey` 变化时客户端分页回到第 1 页。

### 5.4 领域组件（`src/components/domain`）

- `SeverityBadge`（严重/高/中/低/信息 + 色点，sm/md/lg；同时导出 `normalizeSeverity` `severityLabel` `severityRank` `SEVERITY_LABEL` `SEVERITY_HEX`）、`RiskScore`（0–100 评分条 + 等级映射）、`StatusPill`（告警/事件/审批/播报/探针/动作等状态的中文标签与色调，warn 自动脉冲点）。
- `AssetChip`、`IocChip`（类型图标 + 中文类型 + 中间截断 + 复制）、`MitreBadge`（T 编号 + 14 战术中文名）、`KillChainRibbon`（10 阶段点亮点线，可点击过滤）。
- `Timeline`（左侧等宽时间 + 圆点竖线 + 右侧卡片，支持 actor/tags/onClick）、`PageHeader`（标题 + 面包屑 + 操作区）、`SectionCard`（tone=gold 为鎏金描边 + 角标，可嵌入 loading 骨架）、`StatCard`、`ChartCard`（定高图表容器，loading/empty 自动处理）、`TimeRangeBar`（快捷时间条 + 刷新 + 时区显示）、`EvidencePanel`（描述列表 + 证据分区）。

### 5.5 Hooks

- `useUrlParam(key, default)` / `useUrlNumber` / `useTabParam` / `useDrawerParam`：URL 查询参数状态（`replace` 写入，空值/默认值自动移除参数）。
- `useMediaQuery` / `useIsMobile`（<1024px）。
- `useConfirmedAction`：**确认令牌流程统一封装**——见 §7。
- `useSystemInfo`：`GET /system/info` → `{info, features, demoMode, ttsEnabled, isLoading, isError}`。
- `useAlertsCenter`：顶栏告警中心数据（staleTime 15s，refetch 60s，`ALERT_CENTER_KEY` 供 WS 失效）。
- `useDocumentTitle`：`{title} · 溯澜 NDR`。

### 5.6 全局壳层行为

- **AppLayout**：桌面侧栏 232px（折叠 64px，`localStorage['tj.ui.sidebarCollapsed']` 持久化）；顶栏 56px：面包屑、`⌘K / Ctrl+K` 全局搜索按钮与命令面板、WS 状态灯（实时/连接中/重连中/已断开）、语音播报开关（占位，仅切换 `broadcastMuted`）、播报队列指示（`GET /broadcasts/queue`，>0 金色计数，点击进入 `/notifications?tab=broadcasts`）、告警中心抽屉（`GET /alerts?sort=-last_seen&page_size=20`，new 计数红点，`alert.*` WS 事件到达自动刷新）、用户菜单（修改密码 / 系统设置[admin] / 关于 / 退出登录）。`<1024px` 时侧栏变为抽屉。
- **全局细条**：`demoMode` 为真时内容区顶部金色细条「演示模式 · 数据为合成/模拟」；WS 处于重连/断开时橙色细条「实时连接已断开，正在重连…」。
- **命令面板**：`Ctrl/⌘+K` 打开；空输入显示快捷入口（进入态势大屏 / 新建全流量回溯 / 告警中心 / 响应处置）；输入后按 `resolveSearchTarget` 解析 `ip:` `domain:` `hash:` `alert:` `incident:` `event:` `asset:` `file:` `user:` `http:` 等意图，纯数字 → 告警详情、IPv4 → `/search?q=ip:...`，同时匹配页面名称（无权限页面显示「需管理员」并仍可进入查看 403 说明）。
- **ScreenLayout**：1920×1080 逻辑画布，`transform: scale(min(w/1920, h/1080))` 居中、上下/左右黑边；顶栏 72px（衬线品牌、四屏切换、实时时钟、示警总数、全屏、返回控制台）；底栏 40px（数据同步 15s + 上次更新、WS 通道状态、最新告警跑马灯 ticker）；路由切换 200ms 淡入；不显示滚动条；`document.documentElement.dataset.page = 'screen'` 供全局样式区分。
- **401 处理**：`api/client.ts` 收到 401 时用 refresh_token 单飞刷新并重放原请求一次；刷新失败清空会话并通知 auth store → 自动跳回 `/login?next=...`。`/auth/*` 请求不做刷新重放。

---

## 6. 图表（`src/charts`）

统一使用 `EChart` 封装（按需注册 ECharts 模块 + `tj-mojian` 主题 + ResizeObserver + 卸载 dispose + 空态/loading 占位 + 点击回调）：

- `theme.ts`：`CHART_COLORS`（8 色固定序）、严重级/攻击链映射、`tjTooltip`、`tjGrid`（仅横向网格线）、`tjCategoryAxis` / `tjValueAxis`（11px 轴标签 `ink-3`）、`tjLegend`、`emptyGraphicOption`、`chartAnimation`（默认关闭；`prefers-reduced-motion` 时强制关闭）、时间/数值格式化。
- `EChart`：`{option, height='100%', loading?, empty?, emptyText?='暂无数据', onClick?, onEvents?, ariaLabel?, notMerge?}`。
- `TrendChart`：折线/柱状趋势图，支持多序列、堆叠、面积、时间轴、自定义数值格式。
- `SeverityDonut`：严重级环形分布 + 右侧可点击图例过滤。
- `TopBarList`：轻量水平排行榜（自绘，非 ECharts），带序号、截断标签、条形与数值。

约定：透明背景；`option` 中可直接使用 `chartAnimation()` 与 `tjTooltip`；大屏图表允许一次性入场动画（400ms），控制台关闭动画；空数据用 `empty` 交给组件渲染「暂无数据」。

---

## 7. 确认令牌（428）流程

敏感操作（`service.restart`、`host.reboot`、`network.apply`、`host.isolate`、`host.restore`、`dns.apply`）由后端返回 `428 CONFIRMATION_REQUIRED`。页面使用 `useConfirmedAction` 即可完整接入：

```tsx
const action = useConfirmedAction({
  action: 'service.restart',
  target: 'capture',
  execute: (args: { id: number }, token) =>
    api.post(\`/system/services/\${args.id}/restart\`, undefined, {
      headers: token ? { 'X-Confirm-Token': token } : undefined,
    }),
  successMessage: '服务已重启',
});
// run(args) → 若 428 自动弹出 ConfirmDialog（120s 倒计时，可重新获取令牌）
// → confirm() 携带 X-Confirm-Token 重放；响应 { simulated: true } 时用 info 色 toast，不用绿色
<ConfirmDialog open={action.open} onOpenChange={(o) => !o && action.cancel()} ... />
```

- 令牌获取：`POST /system/confirmations {action, target, purpose: 'ui:' + action}`（需要 admin 角色）；有效期 120s；过期/失效/不匹配时显示明确错误并允许 `reissue()`。
- 模拟结果：后端返回 `{simulated: true, executed: false}` 时以 **info**（而非 success）提示。
- 普通失败：`toast.error`，错误文案优先使用后端 `error.message`，否则 `errorMessage()` 兜底。

---

## 8. 实时通道（WebSocket）

- 地址：`ws(s)://<host>/api/v1/ws?ticket=<ticket>`（`src/realtime/ws.ts`，单例 `realtime`）。票据由 `POST /api/v1/auth/ws-ticket`（已认证，201 `{ticket, token_type:"ws-ticket", expires_in_seconds:30}`）获取，**30 秒有效、一次性**；`?token=<access_token>` 已不再接受。非浏览器客户端也可用 `Authorization: Bearer` / `X-API-Key` 头握手。`must_change_password=true` 的用户不能取票据或连接。
- 登录成功 / 已登录进入应用时由 `RealtimeBridge` 调 `realtime.start()`，退出登录时 `stop()`。
- 握手/保活：每 25s 发送 `{"action":"ping"}`；忽略 `pong`。连接后默认订阅当前 token scopes 允许的全部主题，前端再以 `subscribe` 帧订阅 `WS_TOPICS`：`alerts incidents broadcasts probes capture responses notifications ai stats signatures logs`；受限 API Token 无权订阅的主题会被忽略并先收到 `{type:"error", code:"FORBIDDEN", denied:[...]}` 帧，再收到 `{type:"subscribed", topics:[...]}`。
- 断开重连：指数退避 1s→2s→4s…封顶 30s，±20% 抖动；关闭码 4401（凭据失效）时先单飞 `refreshSession()`，成功则重新取 ws-ticket 并立即重连，失败清空会话回登录页；1001/1013/网络断开按退避重连。
- 重连成功：调用 `realtime.onReconnected`（`RealtimeBridge` 中失效全部查询以拉取快照）。
- 业务桥接：`alert.*` 失效 `ALERT_CENTER_KEY` 与当前查询；`broadcast.*` 失效 `['broadcasts','queue']`。
- 页面订阅：`useWsEvent('stats.tick', (ev) => ...)` 或 `useWsEvent('*', handler)`；`useWsStatus()` 返回 `idle|connecting|connected|reconnecting|disconnected`。
- `web_speech` 播报：服务端不提供 TTS，前端由浏览器 Web Speech API / WebAudio 实现（T17 通知页负责）；本层只提供顶栏语音开关占位与 `broadcastMuted` 状态。

---

## 9. 登录与账号页

- **登录页**（`/login`）：左侧品牌「溯澜 · 以镜观流，以鉴断链」+ 星图罗盘 + 版本；右侧玻璃拟态卡片：用户名/密码（显示切换）、记住用户名（`localStorage['tj.login.username']`）、错误信息（401 统一显示“用户名或密码错误 / 请检查大小写与输入法后重试；连续失败多次将临时锁定账号”，不再区分账号锁定或不存在；429 提示频繁并给出等待秒数，网络错误单独文案）、`?next=` 回跳；演示环境（后端 `/health.demo_mode === true`，或开发环境 `VITE_DEMO_HINT=true`）提示初始账号 `admin`、初始密码为随机生成（查看服务器 `data/initial_admin_password.txt` 或部署设置的 `NDR_INITIAL_ADMIN_PASSWORD`），首次登录需改密。
- **修改密码页**（`/change-password`）：全屏独立布局；读取 `GET /system/settings?category=security` 获取策略（`security.password.min_length` 默认 8、`security.password.require_complexity` 默认 true：大写/小写/数字/符号至少 3 类），展示规则清单与强度条；`must_change_password=true` 时强制进入且不可跳过；成功后清空会话跳转登录页。
- **初始管理员账号**：`admin`；**不存在公开的固定默认密码**。未设置 `NDR_INITIAL_ADMIN_PASSWORD` 时后端首次启动随机生成强口令并写入 `<数据目录>/initial_admin_password.txt`（0600，仅日志打印路径），首次改密后自动删除；部署安装时由安装器生成并写入 `ndr.env`（600，不在安装输出回显）。首次登录强制改密。

---

## 10. 生产部署（nginx）

`frontend/dist` 为纯静态产物。本仓库提供 `frontend/nginx.conf` 作为示例（块级片段：`map` + `upstream` + `server`，可被 `/etc/nginx/conf.d/` include，或复制其中的 `server` 段到现有 `http {}`）：

- 静态：`root /usr/share/nginx/html`（指向 `dist` 内容）；`location / { try_files $uri $uri/ /index.html; }` 支持所有 history 深链刷新；`/assets/` 强缓存 30 天；`index.html` 不缓存。
- 反向代理：`/api/v1/ws`（WebSocket：`Upgrade/Connection` + 3600s 超时 + 关闭缓冲）；`/api/`（REST，300s 超时、关闭请求/响应缓冲、`client_max_body_size 512m` 以支持 PCAP/特征库/日志上传）；`/health`、`/version` 根路径转发。
- 生产环境前端与 API 同源，无需 CORS；若使用 HTTPS，WebSocket 自动走 `wss`。
- 也可由后端 FastAPI 直接托管 `frontend/dist`（开发联调时可见）；生产推荐 nginx。
- 交付给部署任务（T14 `deploy/`）时请以其 `docker-compose` / nginx 配置为准；本文件为前端侧参考实现，二者保持一致即可。

---

## 11. 测试

```bash
cd frontend && npm test
```

覆盖范围（Vitest + jsdom，`src/**/*.test.{ts,tsx}`）：

- `src/api/client.test.ts`：鉴权头与 `X-Request-ID`、root base、JSON/204、网络错误 `NETWORK_ERROR`、AbortError 透传、错误体解析、非 JSON 5xx、422 字段错误映射、429 `retryAfter`、428 `isConfirmationRequired`、403 `PASSWORD_CHANGE_REQUIRED` 会话事件、401 并发单飞刷新并重放、刷新失败不重放、`/auth/*` 不刷新、`retryOn401=false`、无 refresh token 清会话。
- `src/hooks/useConfirmedAction.test.tsx`：428→获取令牌→带令牌重试、simulated 用 info toast、过期阻止执行、取令牌失败、普通失败不弹窗、确认后再次 428 提示失效、取消重置。
- `src/app/guards.test.tsx`：RequireRole 原地 403 文案与角色、admin/analyst 放行、AuthGate 未登录→`/login?next=`、must_change_password→`/change-password`、PublicOnly 安全回跳与非法 next 回落。
- `src/app/routes.test.ts`：26 条路由路径、4 屏在最前、19 条侧栏项、3 条隐藏详情、admin 专属路由、顺序=路由表、findRoute 动态段、resolveActiveNav 回落父级。
- `src/lib/*.test.ts`：format（数字/字节/时长/相对时间/快捷区间）、permissions、search（意图解析/next 清洗）、backoff（抖动与封顶）、password（策略/复杂度/强度）、cn（自定义字号与 twMerge）、version（与 package.json、后端 `__version__` 一致）。
- `src/stores/toast.test.ts`：默认时长、去重、最多 5 条、手动关闭。

> `src/test/setup.ts` 已 shim `matchMedia`、`ResizeObserver`、`scrollIntoView`、`setPointerCapture`/`hasPointerCapture`/`releasePointerCapture`，并清理 localStorage。项目未引入 `@testing-library/jest-dom`，断言请使用原生 DOM API。

---

## 12. 验收记录（T3，2026-12-14）

- `npm run build`（`tsc --noEmit && vite build`）：通过，产物 `dist/index.html` + 分包（react / query / echarts / index）。
- `npm test`：13 个测试文件 / 88 用例全部通过（含 `cn.test.ts` 字体-颜色合并回归、`src/components/ui/smoke.test.tsx` 可复用组件冒烟 5 例：DataTable 服务端分页与空态/错误态、基础控件/Banner/Tag/Stat/Progress、FilterBar/SectionCard/PageHeader/DescriptionList/CodeBlock/Tabs、领域组件与图表容器/排名条、Modal 与 ConfirmDialog）。
- 登录联动真实后端：`POST /api/v1/auth/login` 200 → 进入 `/dashboard`；`must_change_password=true` 的 admin 账号登录后被强制导向 `/change-password` 且无法跳过。
- 视觉验收：1440×900 与 1920×1080 下登录页、AppLayout（占位总览）、ScreenLayout（1920×1080 画布 / 1440×900 缩放 0.75 居中黑边）、修改密码页、403、404、关于页、命令面板、用户菜单、告警抽屉、移动侧栏抽屉（900×800）截图核对，无横向溢出与布局破损；截图位于仓库根目录 `output/capture/t3-*.png`。
- 已知后端缺口（不影响前端验收）：当前后端尚未注册 `/system/info`、`/system/services`、`/alerts`、`/broadcasts/queue`（404），相关 UI 均按降级态展示；接口上线后自动恢复真实数据。
