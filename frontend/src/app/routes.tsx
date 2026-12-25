import { lazy, type ReactNode } from 'react';
import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  ArrowUpCircle,
  BellRing,
  Boxes,
  Cable,
  Crosshair,
  FileText,
  Globe,
  History,
  Info,
  LayoutDashboard,
  Megaphone,
  Network,
  Palette,
  Radar,
  ScanSearch,
  ScrollText,
  SearchCode,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  UserCog,
  Workflow,
  Zap,
} from 'lucide-react';
import type { Role } from '@/types/api';

// 路由级懒加载：首屏只下载当前路由所需的页面 chunk，其余页面在导航时按需加载。
// 每条路由仍保留 element: <XxxPage />，路由元数据与权限/导航契约不变。
const OverviewPage = lazy(() => import('@/pages/screen/OverviewPage'));
const TopologyPage = lazy(() => import('@/pages/screen/TopologyPage'));
const GeoPage = lazy(() => import('@/pages/screen/GeoPage'));
const AttackChainPage = lazy(() => import('@/pages/screen/AttackChainPage'));
const DashboardPage = lazy(() => import('@/pages/dashboard/DashboardPage'));
const CapturePage = lazy(() => import('@/pages/capture/CapturePage'));
const DetectionPage = lazy(() => import('@/pages/detection/DetectionPage'));
const EventsPage = lazy(() => import('@/pages/events/EventsPage'));
const EventDetailPage = lazy(() => import('@/pages/events/EventDetailPage'));
const AlertsPage = lazy(() => import('@/pages/alerts/AlertsPage'));
const AlertDetailPage = lazy(() => import('@/pages/alerts/AlertDetailPage'));
const SearchPage = lazy(() => import('@/pages/search/SearchPage'));
const AssetsPage = lazy(() => import('@/pages/assets/AssetsPage'));
const AssetDetailPage = lazy(() => import('@/pages/assets/AssetDetailPage'));
const IntelPage = lazy(() => import('@/pages/intel/IntelPage'));
const AiPage = lazy(() => import('@/pages/ai/AiPage'));
const ReportsPage = lazy(() => import('@/pages/reports/ReportsPage'));
const ResponsePage = lazy(() => import('@/pages/response/ResponsePage'));
const NotificationsPage = lazy(() => import('@/pages/notifications/NotificationsPage'));
const LogsPage = lazy(() => import('@/pages/logs/LogsPage'));
const DistributedPage = lazy(() => import('@/pages/distributed/DistributedPage'));
const NetworkPage = lazy(() => import('@/pages/network/NetworkPage'));
const SystemPage = lazy(() => import('@/pages/system/SystemPage'));
const UpgradePage = lazy(() => import('@/pages/system/UpgradePage'));
const HostMonitorPage = lazy(() => import('@/pages/system/HostMonitorPage'));
const UsersPage = lazy(() => import('@/pages/system/UsersPage'));
const AuditPage = lazy(() => import('@/pages/system/AuditPage'));
const AboutPage = lazy(() => import('@/pages/about/AboutPage'));
const AccountSecurityPage = lazy(() => import('@/pages/account/AccountSecurityPage'));
const AccountAppearancePage = lazy(() => import('@/pages/account/AccountAppearancePage'));

export type NavGroupId = 'screen' | 'monitor' | 'analyze' | 'respond' | 'platform';

export interface NavGroup {
  id: NavGroupId;
  /** 中文分组名 */
  label: string;
  /** 等宽英文小标 */
  caption: string;
}

export const NAV_GROUPS: NavGroup[] = [
  { id: 'screen', label: '态势大屏', caption: 'SCREEN' },
  { id: 'monitor', label: '监测作战', caption: 'MONITOR' },
  { id: 'analyze', label: '分析与智能', caption: 'ANALYZE' },
  { id: 'respond', label: '响应与协同', caption: 'RESPOND' },
  { id: 'platform', label: '平台运维', caption: 'PLATFORM' },
];

export interface RouteDef {
  /** 完整路径（含动态段，如 /events/:id） */
  path: string;
  title: string;
  description: string;
  element: ReactNode;
  /** 访问所需最低角色（viewer < analyst < admin） */
  minRole: Role;
  group: NavGroupId;
  /** 侧栏显示名（缺省用 title） */
  navLabel?: string;
  icon: LucideIcon;
  /** 详情等子路由：不在侧栏出现 */
  hidden?: boolean;
  /** 高亮/面包屑所属的父级导航路径 */
  parent?: string;
  /** 大屏路由（ScreenLayout） */
  screen?: boolean;
  /** 全局搜索关键字 */
  keywords?: string;
}

const screenRoutes: RouteDef[] = [
  {
    path: '/screen/overview',
    title: '态势总览',
    description: '全局态势主视觉：流量趋势、告警热力、攻击来源与重点事件一屏尽览。',
    element: <OverviewPage />,
    minRole: 'viewer',
    group: 'screen',
    icon: Radar,
    screen: true,
    keywords: '大屏 总览 态势 overview',
  },
  {
    path: '/screen/topology',
    title: '网络拓扑',
    description: '资产与通信关系拓扑：节点风险着色、异常链路高亮与下钻。',
    element: <TopologyPage />,
    minRole: 'viewer',
    group: 'screen',
    icon: Network,
    screen: true,
    keywords: '大屏 拓扑 网络 topology',
  },
  {
    path: '/screen/geo',
    title: '地理态势',
    description: '攻击来源与目标分布：世界地图、流向弧线与国家/地区排行。',
    element: <GeoPage />,
    minRole: 'viewer',
    group: 'screen',
    icon: Globe,
    screen: true,
    keywords: '大屏 地图 地理 geo',
  },
  {
    path: '/screen/attack-chain',
    title: '攻击链',
    description: 'Kill Chain 阶段带与实时攻击链：按阶段点亮、逐节点回放。',
    element: <AttackChainPage />,
    minRole: 'viewer',
    group: 'screen',
    icon: Workflow,
    screen: true,
    keywords: '大屏 攻击链 kill chain',
  },
];

const consoleRoutes: RouteDef[] = [
  {
    path: '/dashboard',
    title: '总览',
    description: '全局态势一屏掌握：KPI、告警趋势、严重级分布、Top 风险与系统健康。',
    element: <DashboardPage />,
    minRole: 'viewer',
    group: 'monitor',
    navLabel: '总览',
    icon: LayoutDashboard,
    keywords: 'dashboard 总览 首页 概览 KPI 态势',
  },
  {
    path: '/capture',
    title: '采集与解析',
    description: '旁路镜像全流量采集、协议解析与 PCAP 取证库。',
    element: <CapturePage />,
    minRole: 'viewer',
    group: 'monitor',
    icon: Cable,
    keywords: '流量 采集 解析 pcap 接口 抓包 文件 dns tls capture',
  },
  {
    path: '/detection',
    title: '检测引擎与规则',
    description: 'IDS / AV 检测引擎、规则管理与特征库离线升级。',
    element: <DetectionPage />,
    minRole: 'viewer',
    group: 'monitor',
    icon: ScanSearch,
    keywords: '检测 引擎 规则 ids av 特征库 升级 signatures detection',
  },
  {
    path: '/events',
    title: '事件工作台',
    description: '多源告警关联为事件，按攻击链还原入侵全过程。',
    element: <EventsPage />,
    minRole: 'viewer',
    group: 'monitor',
    icon: ShieldAlert,
    keywords: '事件 攻击链 incident 关联 调查 工作台',
  },
  {
    path: '/alerts',
    title: '告警中心',
    description: '多引擎告警统一收口、多条件筛选与批量处置。',
    element: <AlertsPage />,
    minRole: 'viewer',
    group: 'monitor',
    icon: BellRing,
    keywords: '告警 alert 告警中心 严重 高危',
  },
  {
    path: '/search',
    title: '全流量回溯',
    description: '全流量回溯检索：流、DNS、TLS、文件、日志与告警，支持 PCAP 取证。',
    element: <SearchPage />,
    minRole: 'viewer',
    group: 'analyze',
    icon: SearchCode,
    keywords: '检索 搜索 回溯 pcap 取证 流量 search',
  },
  {
    path: '/assets',
    title: '资产',
    description: '资产台账、被动发现候选与风险分管理。',
    element: <AssetsPage />,
    minRole: 'viewer',
    group: 'analyze',
    icon: Server,
    keywords: '资产 asset 主机 设备 画像',
  },
  {
    path: '/intel',
    title: '威胁情报',
    description: 'IOC 情报库、多源情报查询、Provider 配置与静态沙箱。',
    element: <IntelPage />,
    minRole: 'viewer',
    group: 'analyze',
    icon: Crosshair,
    keywords: '情报 ioc 沙箱 provider 威胁 intel',
  },
  {
    path: '/ai',
    title: 'AI 助手',
    description: 'AI 研判助手：告警与事件分析、报告生成——建议仅供参考，需人工确认。',
    element: <AiPage />,
    minRole: 'viewer',
    group: 'analyze',
    icon: Sparkles,
    keywords: 'ai 助手 研判 对话 报告',
  },
  {
    path: '/reports',
    title: '报告中心',
    description: '日报 / 周报 / 事件报告与 Markdown / JSON 导出。',
    element: <ReportsPage />,
    minRole: 'viewer',
    group: 'analyze',
    icon: FileText,
    keywords: '报告 report 日报 周报',
  },
  {
    path: '/response',
    title: '响应处置',
    description: '响应动作、审批、国产防火墙联动与策略编排。',
    element: <ResponsePage />,
    minRole: 'viewer',
    group: 'respond',
    icon: Zap,
    keywords: '响应 处置 防火墙 封禁 隔离 策略 审批 response',
  },
  {
    path: '/notifications',
    title: '通知与播报',
    description: '播报队列、通知渠道、路由规则与投递记录。',
    element: <NotificationsPage />,
    minRole: 'viewer',
    group: 'respond',
    icon: Megaphone,
    keywords: '通知 播报 渠道 投递 broadcast notification',
  },
  {
    path: '/logs',
    title: '日志接入',
    description: 'syslog / http / file 日志源接入、检索与快速导入。',
    element: <LogsPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: ScrollText,
    keywords: '日志 syslog 接入 log',
  },
  {
    path: '/distributed',
    title: '分布式探针',
    description: '探针节点状态、配置下发、同步批次与注册令牌。',
    element: <DistributedPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: Boxes,
    keywords: '探针 分布式 节点 令牌 probe distributed',
  },
  {
    path: '/network',
    title: '网络配置',
    description: '网卡、静态路由与 DNS 配置；应用操作受确认令牌约束。',
    element: <NetworkPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: Network,
    keywords: '网络 网卡 路由 dns 配置 network',
  },
  {
    path: '/system/host',
    title: '主机实时监控',
    description: '主机 CPU、内存、磁盘、网络、进程与传感器实时监控；2 秒串行轮询，支持暂停与时间窗切换。',
    element: <HostMonitorPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: Activity,
    keywords: '主机 监控 性能 cpu 内存 磁盘 网络 进程 host monitor',
  },
  {
    path: '/system',
    title: '系统设置',
    description: '站点、安全、保留策略、功能开关与主机运维（写操作需管理员）。',
    element: <SystemPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: Settings,
    keywords: '设置 系统 策略 配置 主机 运维 system',
  },
  {
    path: '/system/upgrade',
    title: '系统升级',
    description: '离线整机升级：上传升级包、校验 SHA256、查看升级进度与历史，特权操作由 root 助手执行并支持失败回滚。',
    element: <UpgradePage />,
    minRole: 'viewer',
    group: 'platform',
    icon: ArrowUpCircle,
    keywords: '升级 离线 升级包 系统升级 upgrade offline',
  },
  {
    path: '/system/users',
    title: '用户与令牌',
    description: '用户管理、角色授权与个人 API 令牌。',
    element: <UsersPage />,
    minRole: 'admin',
    group: 'platform',
    icon: UserCog,
    keywords: '用户 令牌 角色 权限 user users token',
  },
  {
    path: '/system/audit',
    title: '审计日志',
    description: '管理操作审计检索、详情 JSON 与 CSV/JSON 导出。',
    element: <AuditPage />,
    minRole: 'admin',
    group: 'platform',
    icon: History,
    keywords: '审计 日志 audit',
  },
  {
    path: '/about',
    title: '关于',
    description: '版本、能力与平台信息。',
    element: <AboutPage />,
    minRole: 'viewer',
    group: 'platform',
    icon: Info,
    keywords: '关于 版本 信息 版本号 about',
  },
  {
    path: '/account/security',
    title: '账户安全',
    description: '两步验证（TOTP）启用/停用、一次性恢复码与登录安全设置。',
    element: <AccountSecurityPage />,
    minRole: 'viewer',
    group: 'platform',
    hidden: true,
    icon: ShieldCheck,
    keywords: '账户 安全 2fa 两步验证 二次验证 动态码 totp 恢复码 account security',
  },
  {
    path: '/account/appearance',
    title: '外观与风格',
    description: '多主题预设、跟随系统、界面密度、字号比例与减少动效；本地保存并实时联动全站与图表。',
    element: <AccountAppearancePage />,
    minRole: 'viewer',
    group: 'platform',
    hidden: true,
    icon: Palette,
    keywords: '外观 主题 风格 皮肤 配色 浅色 深色 密度 字号 动效 appearance theme',
  },
];

/** 隐藏的详情路由（不在侧栏显示） */
const detailRoutes: RouteDef[] = [
  {
    path: '/events/:id',
    title: '事件详情',
    description: '事件概览、攻击链、关联合并、时间线与 AI 研判。',
    element: <EventDetailPage />,
    minRole: 'viewer',
    group: 'monitor',
    parent: '/events',
    hidden: true,
    icon: ShieldAlert,
    keywords: '',
  },
  {
    path: '/alerts/:id',
    title: '告警详情',
    description: '完整证据、原始 JSON、关联流与 PCAP、AI 研判与处置记录。',
    element: <AlertDetailPage />,
    minRole: 'viewer',
    group: 'monitor',
    parent: '/alerts',
    hidden: true,
    icon: BellRing,
    keywords: '',
  },
  {
    path: '/assets/:id',
    title: '资产画像',
    description: '资产身份、风险分构成、最近告警、流量趋势与通信对端。',
    element: <AssetDetailPage />,
    minRole: 'viewer',
    group: 'analyze',
    parent: '/assets',
    hidden: true,
    icon: Server,
    keywords: '',
  },
];

/** 路由页面 chunk 预取表（侧栏悬停/聚焦时调用，提前下载对应页面分包，降低切换等待）。 */
const PAGE_IMPORTS: Record<string, () => Promise<unknown>> = {
  '/screen/overview': () => import('@/pages/screen/OverviewPage'),
  '/screen/topology': () => import('@/pages/screen/TopologyPage'),
  '/screen/geo': () => import('@/pages/screen/GeoPage'),
  '/screen/attack-chain': () => import('@/pages/screen/AttackChainPage'),
  '/dashboard': () => import('@/pages/dashboard/DashboardPage'),
  '/capture': () => import('@/pages/capture/CapturePage'),
  '/detection': () => import('@/pages/detection/DetectionPage'),
  '/events': () => import('@/pages/events/EventsPage'),
  '/alerts': () => import('@/pages/alerts/AlertsPage'),
  '/search': () => import('@/pages/search/SearchPage'),
  '/assets': () => import('@/pages/assets/AssetsPage'),
  '/intel': () => import('@/pages/intel/IntelPage'),
  '/ai': () => import('@/pages/ai/AiPage'),
  '/reports': () => import('@/pages/reports/ReportsPage'),
  '/response': () => import('@/pages/response/ResponsePage'),
  '/notifications': () => import('@/pages/notifications/NotificationsPage'),
  '/logs': () => import('@/pages/logs/LogsPage'),
  '/distributed': () => import('@/pages/distributed/DistributedPage'),
  '/network': () => import('@/pages/network/NetworkPage'),
  '/system': () => import('@/pages/system/SystemPage'),
  '/system/upgrade': () => import('@/pages/system/UpgradePage'),
  '/system/host': () => import('@/pages/system/HostMonitorPage'),
  '/system/users': () => import('@/pages/system/UsersPage'),
  '/system/audit': () => import('@/pages/system/AuditPage'),
  '/about': () => import('@/pages/about/AboutPage'),
  '/account/security': () => import('@/pages/account/AccountSecurityPage'),
  '/account/appearance': () => import('@/pages/account/AccountAppearancePage'),
};

const preloadedPages = new Set<string>();

/** 预取路由页面 chunk（幂等；失败静默忽略，真正导航时由 RouteChunkErrorBoundary 兜底）。 */
export function preloadRoutePage(path: string): void {
  if (preloadedPages.has(path)) return;
  const loader = PAGE_IMPORTS[path];
  if (!loader) return;
  preloadedPages.add(path);
  void loader().catch(() => {
    preloadedPages.delete(path);
  });
}

export const screenNavRoutes: RouteDef[] = screenRoutes;
export const consoleNavRoutes: RouteDef[] = consoleRoutes.filter((r) => !r.hidden);
export const navRoutes: RouteDef[] = [...screenRoutes, ...consoleRoutes].filter((r) => !r.hidden);
export const allRoutes: RouteDef[] = [...screenRoutes, ...consoleRoutes, ...detailRoutes];

const regexCache = new Map<string, RegExp>();

function routeRegex(path: string): RegExp {
  let re = regexCache.get(path);
  if (!re) {
    re = new RegExp('^' + path.replace(/:[^/]+/g, '[^/]+') + '/?$');
    regexCache.set(path, re);
  }
  return re;
}

/** 精确/动态匹配路由定义（忽略末尾斜杠） */
export function findRoute(pathname: string): RouteDef | undefined {
  return allRoutes.find((r) => routeRegex(r.path).test(pathname));
}

/** 按路径字面量取路由定义 */
export function getRouteByPath(path: string): RouteDef | undefined {
  return navRoutes.find((r) => r.path === path);
}

/** 当前路径应高亮的侧栏项（详情页回落到父级列表） */
export function resolveActiveNav(pathname: string): RouteDef | undefined {
  const route = findRoute(pathname);
  if (!route) return undefined;
  const key = route.parent ?? route.path;
  return allRoutes.find((r) => r.path === key) ?? route;
}

export function groupLabel(id: NavGroupId): string {
  return NAV_GROUPS.find((g) => g.id === id)?.label ?? '';
}

export function groupCaption(id: NavGroupId): string {
  return NAV_GROUPS.find((g) => g.id === id)?.caption ?? '';
}

/** 按分组顺序返回导航项（顺序 = 路由表顺序） */
export function navRoutesByGroup(): { group: NavGroup; items: RouteDef[] }[] {
  return NAV_GROUPS.map((group) => ({
    group,
    items: navRoutes.filter((r) => r.group === group.id),
  })).filter((g) => g.items.length > 0);
}
