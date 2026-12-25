// T61：态势大屏实时窗口（window=realtime，最近 60 秒）与实时状态快照的纯函数辅助。
// 仅消费 T60 契约：GET /dashboards/*?window=realtime（meta.realtime / meta.refresh_after_ms）与 GET /dashboards/realtime-status。
import { CAPTURE_REASON_GUIDE } from '@/pages/capture/captureHealth';
import { formatNumber, formatTime } from '@/lib/format';
import { SCREEN_WINDOWS, type DashboardMeta, type RealtimeStatusCapture, type RealtimeStatusResponse, type ScreenWindow } from '@/types/screen';

export const REALTIME_WINDOW: ScreenWindow = 'realtime';
/** 实时窗口默认刷新间隔（后端未给 refresh_after_ms 时的回落值） */
export const REALTIME_POLL_FALLBACK_MS = 3000;
/** 实时刷新间隔保护区间：过快会压垮后端，过慢会失去实时意义 */
export const REALTIME_POLL_MIN_MS = 2000;
export const REALTIME_POLL_MAX_MS = 10_000;
/** 请求失败时的指数退避上限 */
export const REALTIME_BACKOFF_MAX_MS = 30_000;
/** 实时状态条轮询间隔（与 refresh_after_ms 默认值一致） */
export const REALTIME_STATUS_POLL_MS = 3000;
/** 超过该时长未成功更新即视为陈旧（不显示「实时」） */
export const REALTIME_STALE_AFTER_MS = 10_000;

/** 解析并校验 URL 中的 window 参数；非法/缺失回退 fallback（默认实时，T78）。 */
export function resolveScreenWindow(raw: string | null | undefined, fallback: ScreenWindow = 'realtime'): ScreenWindow {
  return (SCREEN_WINDOWS.some((w) => w.key === raw) ? raw : fallback) as ScreenWindow;
}

export function isScreenWindow(raw: unknown): raw is ScreenWindow {
  return typeof raw === 'string' && SCREEN_WINDOWS.some((w) => w.key === raw);
}

/**
 * 是否为携带非实时时间窗（1h/6h/24h/7d/30d）的大屏历史查询。
 * 大屏 history 查询按请求耗时可达 10s+，15s 软刷新会反复打断/重取它们；这类查询由切窗与手动刷新负责。
 */
export function isHistoricalScreenQueryKey(queryKey: readonly unknown[]): boolean {
  if (queryKey[0] !== 'screen') return false;
  return queryKey.some((part, idx) => idx > 0 && typeof part === 'string' && isScreenWindow(part) && part !== REALTIME_WINDOW);
}

/** 大屏 15s 软刷新谓词：保留各前缀刷新，但跳过历史时间窗的 screen 查询（仅实时窗口与状态查询自动刷新）。 */
export function shouldScreenSoftRefresh(queryKey: readonly unknown[], prefixes: readonly string[] = ['screen', 'stats', 'alerts', 'incidents', 'dashboard']): boolean {
  if (isHistoricalScreenQueryKey(queryKey)) return false;
  return prefixes.includes(String(queryKey[0] ?? ''));
}

/** 把后端的 refresh_after_ms 归一化到 [2s, 10s]；缺失/非法回落 3000ms。 */
export function normalizeRefreshMs(raw: unknown, fallback = REALTIME_POLL_FALLBACK_MS): number {
  const n = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : NaN;
  if (!Number.isFinite(n) || n <= 0) return fallback;
  return Math.min(REALTIME_POLL_MAX_MS, Math.max(REALTIME_POLL_MIN_MS, Math.round(n)));
}

/** 失败退避：base * 2^failures，封顶 REALTIME_BACKOFF_MAX_MS。 */
export function realtimeBackoffMs(baseMs: number, failureCount: number): number {
  const n = Math.max(0, Math.floor(failureCount));
  return Math.min(REALTIME_BACKOFF_MAX_MS, baseMs * Math.pow(2, Math.min(n, 5)));
}

export interface RealtimePollOptions {
  /** 响应 meta.refresh_after_ms（实时窗口=3000；其他/缺失=null） */
  refreshAfterMs?: number | null;
  /** 最近一次请求是否失败 */
  isError?: boolean;
  /** 连续失败次数（用于退避） */
  errorUpdateCount?: number;
  /** 页面是否隐藏（隐藏时暂停轮询） */
  hidden?: boolean;
  /** 手动暂停（如拓扑页冻结） */
  paused?: boolean;
}

/**
 * 实时窗口轮询间隔选择：
 * - 非 realtime / 暂停 / 页面隐藏 → false（不排下一次轮询）；
 * - 成功 → 归一化后的 refresh_after_ms（2s–10s）；
 * - 失败 → 指数退避（封顶 30s），避免刷屏。
 * React Query 每轮请求结束才安排下一次，不会并发重叠；切窗/卸载通过 queryKey 与 AbortSignal 取消。
 */
export function realtimeRefetchInterval(win: ScreenWindow, opts: RealtimePollOptions = {}): number | false {
  if (win !== REALTIME_WINDOW) return false;
  if (opts.paused) return false;
  if (opts.hidden) return false;
  const base = normalizeRefreshMs(opts.refreshAfterMs);
  if (opts.isError) return realtimeBackoffMs(base, opts.errorUpdateCount ?? 0);
  return base;
}

export function isDocumentHidden(): boolean {
  return typeof document !== 'undefined' && document.visibilityState === 'hidden';
}

/**
 * 让不支持 AbortSignal 的服务方法也能响应 React Query 的取消信号：
 * 切窗/卸载/禁用查询时立即以 AbortError 结束等待（HTTP 请求本身无法中止，但结果不会被应用到页面或缓存）。
 */
export function withAbortSignal<T>(promise: Promise<T>, signal?: AbortSignal): Promise<T> {
  if (!signal) return promise;
  return new Promise<T>((resolve, reject) => {
    if (signal.aborted) {
      promise.catch(() => undefined);
      reject(new DOMException('Aborted', 'AbortError'));
      return;
    }
    const onAbort = () => {
      promise.catch(() => undefined);
      reject(new DOMException('Aborted', 'AbortError'));
    };
    signal.addEventListener('abort', onAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener('abort', onAbort);
        resolve(value);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      },
    );
  });
}

const MINUTE_MS = 60_000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

/** 短时窗口（最近 5/15/30 分钟）：仍会定时刷新，便于持续观察近期数据。 */
export const SHORT_SCREEN_WINDOWS: readonly ScreenWindow[] = ['5m', '15m', '30m'];
/** 短时窗口轮询间隔（毫秒） */
export const SHORT_WINDOW_POLL_MS = 15_000;

export function isShortScreenWindow(win: ScreenWindow): boolean {
  return SHORT_SCREEN_WINDOWS.includes(win);
}

/** 各非实时窗口的跨度（毫秒）；realtime 固定 60 秒。 */
export const SCREEN_WINDOW_SPAN_MS: Record<ScreenWindow, number> = {
  realtime: 60_000,
  '5m': 5 * MINUTE_MS,
  '15m': 15 * MINUTE_MS,
  '30m': 30 * MINUTE_MS,
  '1h': HOUR_MS,
  '6h': 6 * HOUR_MS,
  '24h': 24 * HOUR_MS,
  '7d': 7 * DAY_MS,
  '30d': 30 * DAY_MS,
};

/**
 * 把大屏时间窗换算为 ISO [start, end]（供只支持 start/end 的列表接口，如 GET /incidents）。
 * 30d 返回 null：保持升级前的无 start/end 查询行为不变。
 */
export function screenWindowRange(win: ScreenWindow, nowMs: number = Date.now()): { start: string; end: string } | null {
  if (win === '30d') return null;
  const span = SCREEN_WINDOW_SPAN_MS[win];
  return { start: new Date(nowMs - span).toISOString(), end: new Date(nowMs).toISOString() };
}

/** 从聚合响应中读取 refresh_after_ms：响应顶层（T60 契约）或 meta 内（兼容嵌套形式）。 */
export function refreshAfterMsOf(data: unknown): number | null | undefined {
  if (!data || typeof data !== 'object') return undefined;
  const obj = data as { refresh_after_ms?: unknown; meta?: unknown };
  if (obj.refresh_after_ms !== undefined) return obj.refresh_after_ms as number | null | undefined;
  if (obj.meta && typeof obj.meta === 'object' && 'refresh_after_ms' in obj.meta) {
    return (obj.meta as { refresh_after_ms?: number | null }).refresh_after_ms;
  }
  return undefined;
}

export interface PollableQuery {
  state: {
    data?: unknown;
    status?: string;
    errorUpdateCount?: number;
  };
}

/** 供 React Query refetchInterval 回调使用：读取响应中的 refresh_after_ms，处理隐藏暂停与失败退避。 */
export function screenQueryRefetchInterval(
  win: ScreenWindow,
  query: PollableQuery,
  opts: { paused?: boolean } = {},
): number | false {
  const pollOpts: RealtimePollOptions = {
    refreshAfterMs: refreshAfterMsOf(query.state.data),
    isError: query.state.status === 'error',
    errorUpdateCount: query.state.errorUpdateCount ?? 0,
    hidden: isDocumentHidden(),
    paused: opts.paused,
  };
  if (isShortScreenWindow(win)) {
    if (pollOpts.paused || pollOpts.hidden) return false;
    if (pollOpts.isError) return realtimeBackoffMs(SHORT_WINDOW_POLL_MS, pollOpts.errorUpdateCount ?? 0);
    return SHORT_WINDOW_POLL_MS;
  }
  return realtimeRefetchInterval(win, pollOpts);
}

/** 控制台总览非实时窗口的既有轮询间隔（实时窗口改走 3s 实时轮询） */
export const DASHBOARD_OVERVIEW_POLL_MS = 30_000;

/**
 * 控制台总览（/dashboard）时间窗轮询：
 * - 实时窗口 → 与态势大屏一致的 3s 轮询（响应 refresh_after_ms 归一化到 2s–10s，失败指数退避，隐藏暂停）；
 * - 其他窗口 → 既有 30s 轮询（隐藏/暂停时返回 false，配合 React Query 后台不轮询）。
 */
export function dashboardOverviewRefetchInterval(
  win: ScreenWindow,
  opts: RealtimePollOptions = {},
  baseMs: number = DASHBOARD_OVERVIEW_POLL_MS,
): number | false {
  if (win === REALTIME_WINDOW) return realtimeRefetchInterval(win, opts);
  if (opts.paused) return false;
  if (opts.hidden) return false;
  if (isShortScreenWindow(win)) {
    if (opts.isError) return realtimeBackoffMs(SHORT_WINDOW_POLL_MS, opts.errorUpdateCount ?? 0);
    return SHORT_WINDOW_POLL_MS;
  }
  return baseMs;
}

/** 供 React Query refetchInterval 回调使用：总览时间窗（实时 3s / 非实时 30s）与隐藏暂停、失败退避。 */
export function dashboardOverviewQueryInterval(
  win: ScreenWindow,
  query: PollableQuery,
  opts: { paused?: boolean; hidden?: boolean } = {},
): number | false {
  return dashboardOverviewRefetchInterval(win, {
    refreshAfterMs: refreshAfterMsOf(query.state.data),
    isError: query.state.status === 'error',
    errorUpdateCount: query.state.errorUpdateCount ?? 0,
    hidden: opts.hidden ?? isDocumentHidden(),
    paused: opts.paused,
  });
}

export interface ScreenFreshness {
  updatedAt: number | null;
  ageMs: number | null;
  ageSeconds: number | null;
  stale: boolean;
  /** 简短版：最后更新 HH:MM:SS · 距今 x 秒 */
  text: string;
  /** 陈旧/失败时的完整文案 */
  label: string;
}

/** 数据新鲜度：最后更新时间 + 距今秒数；超过阈值或请求失败显式标陈旧，不伪装实时。 */
export function describeFreshness(
  updatedAt: number | null | undefined,
  nowMs: number,
  opts: { staleAfterMs?: number; failed?: boolean; loading?: boolean } = {},
): ScreenFreshness {
  const staleAfter = opts.staleAfterMs ?? REALTIME_STALE_AFTER_MS;
  const failed = Boolean(opts.failed);
  if (updatedAt == null || !Number.isFinite(updatedAt)) {
    if (opts.loading) {
      return { updatedAt: null, ageMs: null, ageSeconds: null, stale: false, text: '加载中…', label: '加载中…' };
    }
    return {
      updatedAt: null,
      ageMs: null,
      ageSeconds: null,
      stale: failed,
      text: failed ? '更新失败 · 尚无可用数据' : '等待首次更新',
      label: failed ? '更新失败 · 尚无可用数据' : '等待首次更新',
    };
  }
  const ageMs = Math.max(0, nowMs - updatedAt);
  const ageSeconds = Math.floor(ageMs / 1000);
  const stale = failed || ageMs > staleAfter;
  const text = `最后更新 ${formatTime(updatedAt)} · 距今 ${ageSeconds} 秒`;
  const label = stale ? (failed ? `更新失败 · 数据陈旧 · ${text}` : `数据陈旧 · ${text}`) : text;
  return { updatedAt, ageMs, ageSeconds, stale, text, label };
}

// ---------- 实时状态快照解析 ----------

/** 顶层降级原因码 → 中文提示 */
export const REALTIME_REASON_LABELS: Record<string, string> = {
  database_error: '数据库异常',
  health_error: '健康检查异常',
  websocket_unavailable: '实时通道服务端不可用',
  websocket_error: '实时通道查询异常',
  traffic_query_error: '流量统计查询异常',
  threats_query_error: '威胁统计查询异常',
};

export function realtimeReasonLabel(code: string): string {
  if (REALTIME_REASON_LABELS[code]) return REALTIME_REASON_LABELS[code];
  if (CAPTURE_REASON_GUIDE[code]) return CAPTURE_REASON_GUIDE[code].label;
  return code;
}

export interface RealtimeReason {
  code: string;
  label: string;
}

function joinReasons(data: RealtimeStatusResponse | null | undefined): RealtimeReason[] {
  const out: RealtimeReason[] = [];
  const seen = new Set<string>();
  const add = (list: unknown) => {
    if (!Array.isArray(list)) return;
    for (const v of list) {
      if (typeof v !== 'string') continue;
      const code = v.trim();
      if (!code || seen.has(code)) continue;
      seen.add(code);
      out.push({ code, label: realtimeReasonLabel(code) });
    }
  };
  add(data?.degraded_reasons);
  add(data?.capture?.degraded_reasons);
  return out;
}

export type RealtimeStatusPhase = 'loading' | 'live' | 'degraded' | 'stale' | 'error';

export interface RealtimeStatusView {
  phase: RealtimeStatusPhase;
  /** 短标签：实时 / 降级 / 数据陈旧 / 连接中断 / 加载中 */
  label: string;
  /** 详细说明（悬停/展开） */
  detail: string;
  reasons: RealtimeReason[];
  /** 当前展示数据是否为陈旧数据（上一份快照） */
  stale: boolean;
  updatedAt: number | null;
  ageMs: number | null;
  freshness: ScreenFreshness;
  data: RealtimeStatusResponse | null;
}

/**
 * 由 React Query 状态推导实时状态条语义：
 * - 无数据：请求失败 → error「连接中断」，否则 loading「加载中」；
 * - 有数据但请求失败或超过 10s 未更新 → stale「连接中断·数据陈旧 / 数据陈旧」，保留上次快照；
 * - 新鲜：仅当后端 status=live 且 capture.ready=true 且 websocket.available 不为 false → live，否则 degraded（未知状态绝不显示实时）。
 */
export function deriveRealtimeStatus(input: {
  data?: RealtimeStatusResponse | null;
  updatedAt?: number | null;
  now: number;
  isError?: boolean;
  isLoading?: boolean;
  staleAfterMs?: number;
}): RealtimeStatusView {
  const data = input.data ?? null;
  const isError = Boolean(input.isError);
  const staleAfter = input.staleAfterMs ?? Math.max(REALTIME_STALE_AFTER_MS, normalizeRefreshMs(data?.refresh_after_ms) * 3);
  const freshness = describeFreshness(data ? input.updatedAt ?? null : null, input.now, { staleAfterMs: staleAfter, failed: isError });
  const reasons = joinReasons(data);
  if (!data) {
    const phase: RealtimeStatusPhase = isError ? 'error' : 'loading';
    const label = phase === 'error' ? '连接中断' : '加载中';
    return {
      phase,
      label,
      detail: phase === 'error' ? '实时状态接口不可用，正在自动重试' : '正在获取实时状态快照',
      reasons: [],
      stale: phase === 'error',
      updatedAt: null,
      ageMs: null,
      freshness,
      data: null,
    };
  }
  const updatedAt = input.updatedAt ?? null;
  const stale = isError || freshness.stale;
  if (stale) {
    const label = isError ? '连接中断' : '数据陈旧';
    return {
      phase: 'stale',
      label,
      detail: isError ? `实时状态接口请求失败，保留上次快照；${freshness.text}` : `实时状态超过 ${Math.round(staleAfter / 1000)} 秒未更新；${freshness.text}`,
      reasons,
      stale: true,
      updatedAt,
      ageMs: freshness.ageMs,
      freshness,
      data,
    };
  }
  const captureReady = data.capture?.ready === true;
  const wsAvailable = data.websocket?.available !== false;
  const live = data.status === 'live' && captureReady && wsAvailable;
  if (live) {
    return {
      phase: 'live',
      label: '实时',
      detail: '真实采集与实时通道运行中',
      reasons: [],
      stale: false,
      updatedAt,
      ageMs: freshness.ageMs,
      freshness,
      data,
    };
  }
  const reasonText = reasons.length > 0 ? reasons.map((r) => r.label).join('、') : '后端标记为降级';
  return {
    phase: 'degraded',
    label: '降级',
    detail: reasonText,
    reasons,
    stale: false,
    updatedAt,
    ageMs: freshness.ageMs,
    freshness,
    data,
  };
}

// ---------- 展示格式化（0 与缺失严格区分：null/undefined → '—'，0 → '0'）----------

export function formatOptionalNumber(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n)) return '—';
  return formatNumber(n);
}

/** 比特率：输入 bytes/s，输出 bps/Kbps/Mbps/Gbps；缺失 → '—' */
export function formatBps(bytesPerSecond: unknown): string {
  if (bytesPerSecond === null || bytesPerSecond === undefined || bytesPerSecond === '') return '—';
  const n = Number(bytesPerSecond);
  if (!Number.isFinite(n) || n < 0) return '—';
  const bps = n * 8;
  if (bps < 1000) return `${bps.toFixed(bps >= 100 ? 0 : 1)} bps`;
  if (bps < 1_000_000) return `${(bps / 1000).toFixed(1)} Kbps`;
  if (bps < 1_000_000_000) return `${(bps / 1_000_000).toFixed(1)} Mbps`;
  return `${(bps / 1_000_000_000).toFixed(2)} Gbps`;
}

/** 探针在线/总数：分别缺失显示 '—'（如 '0 / —'、'— / —'），0 在线保留 '0'。 */
export function formatProbes(probes: RealtimeStatusResponse['probes'] | null | undefined): string {
  return `${formatOptionalNumber(probes?.online)} / ${formatOptionalNumber(probes?.total)}`;
}

/** 最近 60 秒流量摘要：速率 + 流数 */
export function formatTrafficBrief(traffic: RealtimeStatusResponse['traffic'] | null | undefined): string {
  if (!traffic) return '—';
  const bps = formatBps(traffic.bytes_per_second);
  const flows = formatOptionalNumber(traffic.flows);
  if (bps === '—' && flows === '—') return '—';
  return `${bps}·${flows}流`;
}

/** 最近 60 秒流量流速率（流/分）：缺失 → '—'，0 → '0 流/分' */
export function formatFlowsPerMinute(traffic: RealtimeStatusResponse['traffic'] | null | undefined): string {
  const v = formatOptionalNumber(traffic?.flows_per_minute);
  return v === '—' ? '—' : `${v} 流/分`;
}

/** 最近 60 秒报文摘要：包数 · 包/秒；缺失分项用 '—' */
export function formatPacketsBrief(traffic: RealtimeStatusResponse['traffic'] | null | undefined): string {
  if (!traffic) return '—';
  return `${formatOptionalNumber(traffic.packets)} 包 · ${formatOptionalNumber(traffic.packets_per_second)} pps`;
}

/** 采集摘要（紧凑）：正常/降级 · 网卡 · 近 60 秒收包数 */
export function formatCaptureBrief(capture: RealtimeStatusCapture | null | undefined): string {
  if (!capture || typeof capture !== 'object') return '—';
  const ready = capture.ready === true && capture.status === 'ready';
  const iface = capture.active_task?.interface || capture.interface;
  const parts: string[] = [ready ? '采集正常' : '采集降级'];
  parts.push(iface ? String(iface) : '网卡 —');
  parts.push(`${formatOptionalNumber(capture.recent_packets)}包`);
  return parts.join('·');
}

/** 最近告警时间（HH:MM:SS）；缺失 → '—' */
export function formatLatestAlertAt(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  const t = formatTime(value as string);
  return t || '—';
}

export interface RealtimeDetailRow {
  key: string;
  label: string;
  value: string;
}

/** 实时状态详情（展开层/键盘查看）的字段行：缺失用 '—'，0 保留 '0'。 */
export function buildRealtimeDetailRows(data: RealtimeStatusResponse | null | undefined): RealtimeDetailRow[] {
  if (!data) return [];
  const c = data.capture;
  const t = data.traffic;
  const th = data.threats;
  const ws = data.websocket;
  const activeTask = c?.active_task;
  return [
    { key: 'capture', label: '采集状态', value: formatCaptureBrief(c) },
    { key: 'active_task', label: '采集任务', value: activeTask ? `${activeTask.name ?? '任务'}（#${formatOptionalNumber(activeTask.id)} · ${activeTask.status ?? '—'}）` : '—' },
    { key: 'receiving', label: '接收中', value: c ? (c.receiving === true ? '是' : c.receiving === false ? '否' : '—') : '—' },
    { key: 'last_packet', label: '最近收包', value: c?.last_packet_at ? formatTime(c.last_packet_at) : '—' },
    { key: 'websocket', label: '实时通道', value: ws ? (ws.available === true ? `可用 · ${formatOptionalNumber(ws.connections)} 连接` : ws.available === false ? '不可用' : '—') : '—' },
    { key: 'probes', label: '探针在线 / 总数', value: formatProbes(data.probes) },
    { key: 'traffic', label: '最近 60 秒流量', value: formatTrafficBrief(t) },
    { key: 'traffic_packets', label: '最近 60 秒报文', value: t ? `${formatOptionalNumber(t.packets)} 包 · ${formatOptionalNumber(t.packets_per_second)} pps` : '—' },
    { key: 'alerts_new', label: '新增告警', value: formatOptionalNumber(th?.alerts_new) },
    { key: 'alerts_critical', label: '新增严重告警', value: formatOptionalNumber(th?.alerts_critical_new) },
    { key: 'alerts_high', label: '新增高危告警', value: formatOptionalNumber(th?.alerts_high_new) },
    { key: 'incidents_active', label: '活跃事件', value: formatOptionalNumber(th?.incidents_active) },
    { key: 'latest_alert', label: '最新告警时间', value: formatLatestAlertAt(data.latest_alert_at) },
    { key: 'generated', label: '快照生成时间', value: data.generated_at ? formatTime(data.generated_at) : '—' },
  ];
}

export interface RealtimeBrief {
  statusLabel: string;
  capture: string;
  ws: string;
  probes: string;
  traffic: string;
  alertsNew: string;
  alertsCritical: string;
  incidentsActive: string;
  latestAlert: string;
}

/** 底栏始终可见的实时摘要（各字段独立缺失 → '—'，0 保留 '0'） */
export function buildRealtimeBrief(data: RealtimeStatusResponse | null | undefined): RealtimeBrief {
  return {
    statusLabel: data ? (data.status === 'live' ? '实时' : '降级') : '—',
    capture: formatCaptureBrief(data?.capture),
    ws: data?.websocket ? (data.websocket.available ? '可用' : '不可用') : '—',
    probes: formatProbes(data?.probes),
    traffic: formatTrafficBrief(data?.traffic),
    alertsNew: formatOptionalNumber(data?.threats?.alerts_new),
    alertsCritical: formatOptionalNumber(data?.threats?.alerts_critical_new),
    incidentsActive: formatOptionalNumber(data?.threats?.incidents_active),
    latestAlert: formatLatestAlertAt(data?.latest_alert_at),
  };
}

/** 采集原因码中文指引（供实时状态详情使用） */
export function realtimeReasonGuide(code: string): { label: string; advice?: string } {
  const g = CAPTURE_REASON_GUIDE[code];
  if (g) return { label: g.label, advice: g.advice };
  if (REALTIME_REASON_LABELS[code]) return { label: REALTIME_REASON_LABELS[code] };
  return { label: code };
}

export type { DashboardMeta };
