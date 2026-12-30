import { useEffect, useMemo, useRef, useState } from 'react';
import { BackendFreshness } from './components/BackendFreshness';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BellRing,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  Database,
  Globe2,
  Network,
  Radio,
  RefreshCw,
  ShieldAlert,
  Siren,
} from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import {
  CHART_CINNABAR,
  CHART_CYAN,
  CHART_GOLD,
  CHART_OK,
  SeverityDonut,
  TopBarList,
  chartAnimation,
  formatChartNumber,
  formatChartTime,
  tjCategoryAxis,
  tjGrid,
  tjLegend,
  tjTooltip,
  tjValueAxis,
  type TjChartOption,
} from '@/charts';
import { Button } from '@/components/ui/Button';
import { RiskScore } from '@/components/domain/RiskScore';
import { SeverityBadge, normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { StatusPill } from '@/components/domain/StatusPill';
import { useWsStatus } from '@/realtime/hooks';
import type { Severity } from '@/types/api';
import type { IncidentLite, ScreenWindow } from '@/types/screen';
import { formatBytes, formatCompactNumber, formatNumber, formatRelativeTime, formatTime } from '@/lib/format';
import { cn } from '@/lib/cn';
import { useIsReleaseEdition } from '@/lib/edition';
import {
  ScreenBadge,
  ScreenEmpty,
  ScreenError,
  ScreenHeader,
  ScreenKpi,
  ScreenPanel,
  ScreenSkeleton,
  ScreenWindowSwitch,
} from './components/ScreenUI';
import { DetailViewIcon } from './components/ViewportControls';
import { ScreenDetailDialog } from './components/ScreenDetailDialog';
import { ScreenChart, chartRenderMode } from './components/ScreenChart';
import { SCREEN_LIVE_EVENT_TYPES, usePrefersReducedMotion, useScreenLive, useScreenWindow } from './hooks';
import { buildTrafficTrendOption } from './overviewTrafficOption';
import { screenQueryRefetchInterval } from './realtime';
import {
  bytesToBitrate,
  phaseLabel,
  tooltipRow,
  tooltipTitle,
  truncateText,
  windowSeconds,
} from './utils';

interface LiveAlert {
  id: number;
  alert_uid?: string;
  title: string;
  severity: string;
  status?: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  created_at?: string | null;
  incident_id?: number | null;
}

/** 总览页订阅的 WS 事件：从大屏统一下发清单中剔除 `stats.tick`。
 * 后端 core.stats_tick 每 5 秒广播一次 stats.tick（只表示采集统计节拍，不代表总览数据变化）；
 * 若订阅它，useScreenLive 会在每次 tick（600ms 合并后）invalidate 所有 `screen` 查询，
 * 令 overview/traffic 每 5 秒丢缓存重取，并重置 realtime 的 3s 轮询计时。
 * 真实数据变更仍由 alert/incident/attack_chain/probe/capture 等事件触发失效。 */
export const OVERVIEW_LIVE_EVENT_TYPES: string[] = SCREEN_LIVE_EVENT_TYPES.filter((type) => type !== 'stats.tick');

/** 仅保留对象元素：数组容器合法但混入 null/标量时，逐项读取属性仍会抛 TypeError（fuzz 实测）。 */
function objectRows<T extends object>(value: readonly T[] | null | undefined): T[] {
  return Array.isArray(value) ? value.filter((item): item is T => item !== null && typeof item === 'object') : [];
}

function splitBytes(bytes: number | null | undefined): { value: string; unit: string } {
  const text = formatBytes(bytes, 1);
  const idx = text.lastIndexOf(' ');
  if (idx < 0) return { value: text, unit: '' };
  return { value: text.slice(0, idx), unit: text.slice(idx + 1) };
}

/** 从 WS alert.created 负载中提取渲染所需字段；负载非法返回 null */
function liveAlertFromEvent(data: unknown): LiveAlert | null {
  if (!data || typeof data !== 'object') return null;
  const d = data as Record<string, unknown>;
  if (typeof d.id !== 'number' || typeof d.title !== 'string') return null;
  return {
    id: d.id,
    alert_uid: typeof d.alert_uid === 'string' ? d.alert_uid : undefined,
    title: d.title,
    severity: typeof d.severity === 'string' ? d.severity : 'info',
    status: typeof d.status === 'string' ? d.status : undefined,
    src_ip: typeof d.src_ip === 'string' ? d.src_ip : null,
    dst_ip: typeof d.dst_ip === 'string' ? d.dst_ip : null,
    created_at: typeof d.created_at === 'string' ? d.created_at : new Date().toISOString(),
    incident_id: typeof d.incident_id === 'number' ? d.incident_id : null,
  };
}

/** 接口告警 → 可渲染 LiveAlert：逐字段校验类型（接口字段类型漂移时不把对象/数字当字符串渲染）。
 *  无合法数字 id 的记录无法生成详情链接，直接丢弃。 */
function toLiveAlert(a: unknown): LiveAlert | null {
  if (!a || typeof a !== 'object') return null;
  const r = a as Record<string, unknown>;
  if (typeof r.id !== 'number' || !Number.isFinite(r.id)) return null;
  return {
    id: r.id,
    alert_uid: typeof r.alert_uid === 'string' ? r.alert_uid : undefined,
    title: typeof r.title === 'string' && r.title ? r.title : '（无标题告警）',
    severity: typeof r.severity === 'string' ? r.severity : 'info',
    status: typeof r.status === 'string' ? r.status : undefined,
    src_ip: typeof r.src_ip === 'string' ? r.src_ip : null,
    dst_ip: typeof r.dst_ip === 'string' ? r.dst_ip : null,
    created_at: typeof r.created_at === 'string' ? r.created_at : null,
    incident_id: typeof r.incident_id === 'number' && Number.isFinite(r.incident_id) ? r.incident_id : null,
  };
}

// ---------------------------------------------------------------------------
// 子视图：实时告警流
// ---------------------------------------------------------------------------
function AlertStream({
  alerts,
  loading,
  error,
  flashIds,
  onRetry,
  retrying,
}: {
  alerts: LiveAlert[];
  loading: boolean;
  error: string | null;
  flashIds: Set<number>;
  onRetry: () => void;
  retrying: boolean;
}) {
  const navigate = useNavigate();
  const list = Array.isArray(alerts) ? alerts : [];
  if (error) return <ScreenError message={error} onRetry={onRetry} retrying={retrying} />;
  if (loading) return <ScreenSkeleton rows={7} />;
  if (list.length === 0) {
    return (
      <ScreenEmpty
        title="暂无告警"
        icon={<BellRing size={18} />}
        description="当前时间窗内没有产生告警；新告警将通过实时通道自动推送到此处。"
      />
    );
  }
  return (
    <div className="tj-screen-scroll h-full overflow-y-auto px-2 pb-2" data-testid="overview-alert-stream">
      <ul className="flex flex-col gap-1">
        {list.map((a) => {
          const sev = normalizeSeverity(a.severity);
          const timeLabel = a.created_at ? formatRelativeTime(a.created_at) : '—';
          return (
            <li key={a.id}>
              <button
                type="button"
                onClick={() => navigate(`/alerts/${a.id}`)}
                title={`${severityLabel(sev)} · ${a.title}`}
                className={cn(
                  'group flex w-full items-center gap-2.5 rounded-sm border border-transparent px-2 py-1.5 text-left transition-colors hover:border-line-1 hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                  flashIds.has(a.id) && 'tj-alert-flash',
                )}
              >
                <SeverityBadge severity={sev} size="sm" />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-screen-small font-medium text-ink-1 group-hover:text-cyan-400">{a.title}</span>
                  <span className="mt-0.5 flex items-center gap-2 font-mono text-[11px] text-ink-4">
                    <span className="truncate">{(a.src_ip || '—') + ' → ' + (a.dst_ip || '—')}</span>
                  </span>
                </span>
                <span className="flex shrink-0 flex-col items-end gap-0.5">
                  <span className="tj-nums font-mono text-[11px] text-ink-3">{timeLabel}</span>
                  {a.status ? <span className="text-[10px] tracking-[0.08em] text-ink-4">{a.status}</span> : null}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 子视图：重点威胁事件轮播
// ---------------------------------------------------------------------------
function IncidentCarousel({ incidents, loading }: { incidents: IncidentLite[]; loading: boolean }) {
  const navigate = useNavigate();
  const reduced = usePrefersReducedMotion();
  const [index, setIndex] = useState(0);
  const [paused, setPaused] = useState(false);
  // 运行时数据可能不是数组 / 含非对象项：先收口为可渲染列表，空则走空态。
  const list = useMemo(
    () => (Array.isArray(incidents) ? incidents : []).filter((inc): inc is IncidentLite => Boolean(inc) && typeof inc === 'object'),
    [incidents],
  );
  const count = list.length;

  useEffect(() => {
    if (count === 0) setIndex(0);
    else if (index >= count) setIndex(count - 1);
  }, [count, index]);

  useEffect(() => {
    if (count <= 1 || paused || reduced) return undefined;
    const id = window.setInterval(() => setIndex((i) => (i + 1) % count), 6000);
    return () => window.clearInterval(id);
  }, [count, paused, reduced]);

  if (loading) {
    return (
      <div className="flex flex-col gap-2.5 px-4 py-3" aria-busy="true">
        <span className="h-4 w-24 animate-pulse rounded-sm bg-bg-4" aria-hidden />
        <span className="h-5 w-4/5 animate-pulse rounded-sm bg-bg-4" aria-hidden />
        <span className="h-3 w-3/5 animate-pulse rounded-sm bg-bg-4" aria-hidden />
        <span className="h-16 w-full animate-pulse rounded-sm bg-bg-4" aria-hidden />
      </div>
    );
  }
  if (count === 0) {
    return (
      <ScreenEmpty
        title="暂无活跃事件"
        icon={<Siren size={18} />}
        description="关联引擎尚未生成事件；新的威胁事件会自动出现在轮播中。"
      />
    );
  }
  const cur = list[Math.min(index, count - 1)];
  const sev = normalizeSeverity(cur.severity);
  const curId = typeof cur.id === 'number' || typeof cur.id === 'string' ? cur.id : 'unknown';
  const title = typeof cur.title === 'string' && cur.title ? cur.title : '（无标题事件）';
  const attackType = typeof cur.attack_type === 'string' ? cur.attack_type : '';
  const attackStage = typeof cur.attack_stage === 'string' ? cur.attack_stage : '';
  const srcIp = typeof cur.src_ip === 'string' && cur.src_ip ? cur.src_ip : '—';
  const dstIp = typeof cur.dst_ip === 'string' && cur.dst_ip ? cur.dst_ip : '—';
  const lastSeen = typeof cur.last_seen === 'string' ? cur.last_seen : '';
  const riskScore = typeof cur.risk_score === 'number' && Number.isFinite(cur.risk_score) ? cur.risk_score : null;
  const alertCount = typeof cur.alert_count === 'number' && Number.isFinite(cur.alert_count) ? cur.alert_count : null;
  const go = (delta: number) => setIndex((i) => (i + delta + count) % count);
  return (
    <div
      className="flex h-full min-h-0 flex-col px-4 pb-3"
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      data-testid="overview-incident-carousel"
    >
      <button
        key={curId}
        type="button"
        onClick={() => navigate(`/events/${curId}`)}
        className="tj-carousel-enter group flex min-h-0 flex-1 flex-col rounded-md border border-line-1 bg-bg-2/60 p-3 text-left transition-colors hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_40%,transparent)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
      >
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <SeverityBadge severity={sev} size="sm" />
            <StatusPill status={cur.status} />
          </div>
          <span className="font-mono text-[11px] text-ink-4">#{curId}</span>
        </div>
        <div className="mt-2 line-clamp-2 font-display text-[17px] font-semibold leading-snug tracking-[0.03em] text-ink-1 group-hover:text-cyan-400">
          {title}
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-caption text-ink-3">
          {attackType ? (
            <span className="inline-flex items-center gap-1 text-gold-500">
              <Crosshair size={12} aria-hidden /> {attackType}
            </span>
          ) : null}
          {attackStage ? (
            <span className="text-ink-3">阶段 · {phaseLabel(attackStage)}</span>
          ) : null}
          {riskScore !== null ? <RiskScore score={riskScore} size="sm" /> : null}
          {alertCount !== null ? <span>告警 {alertCount} 条</span> : null}
        </div>
        <div className="mt-auto flex items-center justify-between gap-3 pt-3 font-mono text-[11px] text-ink-4">
          <span className="truncate">{srcIp + ' → ' + dstIp}</span>
          <span className="shrink-0">{lastSeen ? formatRelativeTime(lastSeen) : ''}</span>
        </div>
      </button>

      <div className="mt-2 flex shrink-0 items-center justify-between">
        <div className="flex items-center gap-1.5" role="tablist" aria-label="事件轮播指示">
          {list.slice(0, 8).map((inc, i) => (
            <button
              key={typeof inc.id === 'number' || typeof inc.id === 'string' ? inc.id : i}
              type="button"
              aria-label={`查看第 ${i + 1} 个事件`}
              aria-current={i === index ? 'true' : undefined}
              onClick={() => setIndex(i)}
              className={cn(
                'h-1.5 rounded-full transition-all focus-visible:outline-none',
                i === index ? 'w-5 bg-cyan-400' : 'w-1.5 bg-bg-4 hover:bg-ink-4',
              )}
            />
          ))}
        </div>
        <div className="flex items-center gap-1.5">
          <span className="tj-nums mr-1 font-mono text-[11px] text-ink-4">
            {index + 1} / {count}
          </span>
          <button
            type="button"
            onClick={() => go(-1)}
            disabled={count <= 1}
            aria-label="上一个事件"
            className="flex h-6 w-6 items-center justify-center rounded-sm border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 disabled:cursor-not-allowed focus-visible:outline-none"
          >
            <ChevronLeft size={13} aria-hidden />
          </button>
          <button
            type="button"
            onClick={() => go(1)}
            disabled={count <= 1}
            aria-label="下一个事件"
            className="flex h-6 w-6 items-center justify-center rounded-sm border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 disabled:cursor-not-allowed focus-visible:outline-none"
          >
            <ChevronRight size={13} aria-hidden />
          </button>
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 页面：态势总览
// ---------------------------------------------------------------------------
export default function OverviewPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [win, setWin] = useScreenWindow('realtime');
  const wsStatus = useWsStatus();
  const reduced = usePrefersReducedMotion();

  const overviewKey = useMemo(() => ['screen', 'overview', win] as const, [win]);
  const trafficKey = useMemo(() => ['screen', 'traffic', win] as const, [win]);

  const overviewQ = useQuery({
    queryKey: overviewKey,
    queryFn: ({ signal }) => dashboardsApi.overview(win, signal),
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    placeholderData: (prev) => (prev && prev.window === win ? prev : undefined),
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });
  const trafficQ = useQuery({
    queryKey: trafficKey,
    queryFn: ({ signal }) => dashboardsApi.traffic(win, signal),
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    placeholderData: (prev) => (prev && prev.window === win ? prev : undefined),
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });

  const overview = overviewQ.data;
  const traffic = trafficQ.data;

  // 实时告警注入：记录 WS 新推送的告警并短暂高亮
  const [liveAlerts, setLiveAlerts] = useState<LiveAlert[]>([]);
  const [flashIds, setFlashIds] = useState<Set<number>>(() => new Set());
  const flashTimers = useRef<Map<number, number>>(new Map());

  useScreenLive({
    window: win,
    types: OVERVIEW_LIVE_EVENT_TYPES,
    onEvent: (event) => {
      if (event.type !== 'alert.created' && event.type !== 'alert.updated') return;
      const incoming = liveAlertFromEvent(event.data);
      if (!incoming) return;
      setLiveAlerts((prev) => {
        const next = [incoming, ...prev.filter((x) => x.id !== incoming.id)];
        return next.slice(0, 30);
      });
      if (event.type === 'alert.created') {
        setFlashIds((prev) => new Set(prev).add(incoming.id));
        const existing = flashTimers.current.get(incoming.id);
        if (existing) window.clearTimeout(existing);
        const timer = window.setTimeout(() => {
          flashTimers.current.delete(incoming.id);
          setFlashIds((prev) => {
            const n = new Set(prev);
            n.delete(incoming.id);
            return n;
          });
        }, 2200);
        flashTimers.current.set(incoming.id, timer);
      }
    },
  });

  useEffect(() => {
    const timers = flashTimers.current;
    return () => {
      timers.forEach((t) => window.clearTimeout(t));
      timers.clear();
    };
  }, []);

  // 时间窗切换时清空旧窗的实时注入，避免跨窗混入
  useEffect(() => {
    setLiveAlerts([]);
  }, [win]);

  const mergedAlerts = useMemo<LiveAlert[]>(() => {
    const rows = objectRows(overview?.recent_alerts);
    const base = rows.map(toLiveAlert).filter((a): a is LiveAlert => a !== null);
    const baseIds = new Set(base.map((a) => a.id));
    const injected = liveAlerts.filter((a) => !baseIds.has(a.id));
    return [...injected, ...base].slice(0, 30);
  }, [overview?.recent_alerts, liveAlerts]);

  // 手动刷新
  const [refreshing, setRefreshing] = useState(false);
  const refreshAll = async () => {
    setRefreshing(true);
    try {
      await qc.invalidateQueries({ predicate: (q) => String(q.queryKey[0] ?? '') === 'screen' });
      await Promise.all([overviewQ.refetch(), trafficQ.refetch()]);
    } finally {
      setRefreshing(false);
    }
  };

  const kpi = overview?.kpi;
  const trafficKpi = traffic?.kpi;
  const totalBytes = trafficKpi?.bytes ?? kpi?.bytes_total ?? 0;
  const totalFlows = trafficKpi?.flows ?? kpi?.flows_total ?? 0;
  const totalPackets = trafficKpi?.packets ?? kpi?.packets_total ?? 0;
  const winSec = windowSeconds(overview?.start, overview?.end);
  const avgRate = winSec > 0 ? totalBytes / winSec : 0;
  const bytes = splitBytes(totalBytes);
  const loadingOverview = overviewQ.isLoading;
  const degraded = Boolean(overview?.degraded || traffic?.degraded);
  const trafficError = trafficQ.isError ? (trafficQ.error instanceof Error ? trafficQ.error.message : '流量数据加载失败') : null;
  const overviewError = overviewQ.isError && !overview ? (overviewQ.error instanceof Error ? overviewQ.error.message : '总览数据加载失败') : null;

  // ---- 流量趋势图（双轴： Mbps + 会话数） ----
  const trafficOption = useMemo<TjChartOption>(() => {
    const timeline = objectRows(traffic?.timeline);
    return buildTrafficTrendOption({ timeline, winSec, win });
  }, [traffic?.timeline, winSec, win]);

  const trendOption = useMemo(() => {
    const rows = objectRows(overview?.trends);
    const anim = chartAnimation(true);
    return {
      ...anim,
      grid: { ...tjGrid, top: 26, right: 12, bottom: 0, left: 4 },
      legend: { ...tjLegend(true), data: [{ name: '告警' }, { name: '事件' }] },
      tooltip: {
        ...tjTooltip,
        trigger: 'axis',
        formatter: (params: unknown) => {
          const arr = Array.isArray(params) ? params : [params];
          const first = arr[0] as { dataIndex?: number } | undefined;
          const i = first?.dataIndex ?? -1;
          const p = rows[i];
          if (!p) return '';
          return (
            tooltipTitle(formatChartTime(p.bucket, { long: true })) +
            tooltipRow(CHART_CINNABAR, '告警', formatNumber(p.alerts)) +
            tooltipRow(CHART_GOLD, '事件', formatNumber(p.incidents))
          );
        },
      },
      xAxis: { ...tjCategoryAxis, data: rows.map((r) => formatChartTime(r.bucket, { long: win === '7d' || win === '30d' })) },
      yAxis: { ...tjValueAxis, minInterval: 1, axisLabel: { ...tjValueAxis.axisLabel, formatter: (v: number) => formatChartNumber(v) } },
      series: [
        {
          name: '告警',
          type: 'bar',
          barMaxWidth: 14,
          data: rows.map((r) => r.alerts),
          itemStyle: { color: 'color-mix(in srgb, var(--tj-cinnabar-500) 72%, transparent)', borderRadius: [2, 2, 0, 0] },
        },
        {
          name: '事件',
          type: 'line',
          smooth: 0.25,
          showSymbol: false,
          data: rows.map((r) => r.incidents),
          lineStyle: { width: 1.6, color: CHART_GOLD },
          itemStyle: { color: CHART_GOLD },
        },
      ],
    } as TjChartOption;
  }, [overview?.trends, win]);

  // ---- 列表数据 ----
  const sourceItems = useMemo(
    () =>
      objectRows(overview?.top_sources).slice(0, 6).map((s, i) => {
        const source = typeof s.source === 'string' ? s.source : '';
        return {
          key: `${source}-${i}`,
          label: source || '未知来源',
          value: typeof s.count === 'number' && Number.isFinite(s.count) ? s.count : 0,
          onClick: () => navigate(`/alerts?source=${encodeURIComponent(source)}`),
        };
      }),
    [overview?.top_sources, navigate],
  );
  const alertTypeItems = useMemo(
    () =>
      objectRows(overview?.top_alert_types).slice(0, 6).map((t, i) => {
        const alertType = typeof t.alert_type === 'string' ? t.alert_type : '';
        const engine = typeof t.engine === 'string' ? t.engine : '';
        return {
          key: `${alertType}-${i}`,
          label: truncateText(alertType || '未分类', 16),
          title: engine ? `${alertType} · ${engine}` : alertType,
          value: typeof t.count === 'number' && Number.isFinite(t.count) ? t.count : 0,
          sub: engine || undefined,
          onClick: () => navigate(`/alerts?alert_type=${encodeURIComponent(alertType)}`),
        };
      }),
    [overview?.top_alert_types, navigate],
  );
  const appProtoItems = useMemo(
    () =>
      objectRows(traffic?.app_protocol_distribution).slice(0, 6).map((p, i) => {
        const protocol = typeof p.app_protocol === 'string' ? p.app_protocol : '';
        return {
          key: `${protocol}-${i}`,
          label: protocol ? (protocol.toLowerCase() === 'unknown' ? '未识别应用' : protocol) : '未识别应用',
          value: typeof p.flows === 'number' && Number.isFinite(p.flows) ? p.flows : 0,
        };
      }),
    [traffic?.app_protocol_distribution],
  );
  const riskyAssets = objectRows(overview?.top_risky_assets);
  const severityData = objectRows(overview?.severity_distribution);
  const trafficEmpty = objectRows(traffic?.timeline).length === 0;
  const trendEmpty = objectRows(overview?.trends).length === 0;
  const severityEmpty = severityData.length === 0 || severityData.every((s) => !s.count);
  const [selectedSeverity, setSelectedSeverity] = useState<Severity | null>(null);
  const [detailPanel, setDetailPanel] = useState<'traffic' | 'trend' | null>(null);

  const wsRealTime = wsStatus === 'connected';
  const isReleaseEdition = useIsReleaseEdition();

  return (
    <div className="tj-overview-page flex h-full min-h-0 flex-col gap-3" data-testid="overview-page" data-motion={reduced ? 'off' : 'on'}>
      <ScreenHeader
        eyebrow="SCREEN · 01 / OVERVIEW"
        title="态势总览"
        description="全局态势主视觉：流量趋势、告警热力、攻击来源与重点事件一屏尽览。"
      >
        {degraded ? (
          <ScreenBadge tone="gold" dot title={isReleaseEdition ? '部分数据处于降级模式（如外部依赖不可用）' : '部分数据处于降级模式（如演示种子数据或外部依赖不可用）'}>
            降级数据
          </ScreenBadge>
        ) : null}
        <BackendFreshness
          sources={[overview, traffic]}
          fallbackUpdatedAt={overviewQ.dataUpdatedAt || null}
          isError={overviewQ.isError || trafficQ.isError}
          loading={overviewQ.isLoading}
        />
        <ScreenWindowSwitch value={win} onChange={(w: ScreenWindow) => setWin(w)} />
        <Button
          variant="secondary"
          size="sm"
          icon={<RefreshCw size={13} className={cn(refreshing && 'animate-spin')} aria-hidden />}
          onClick={() => void refreshAll()}
          disabled={refreshing}
        >
          刷新
        </Button>
      </ScreenHeader>

      {/* KPI 条 */}
      <div className="grid shrink-0 grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-6 xl:gap-3" data-testid="overview-kpi-row">
        <ScreenKpi
          data-testid="kpi-traffic"
          label="总流量"
          value={loadingOverview ? '—' : bytes.value}
          unit={loadingOverview ? undefined : bytes.unit}
          sub={`${win === 'realtime' ? '实时 60 秒窗口' : `${win.toUpperCase()} 窗口`} · 均速 ${formatBytes(avgRate)}/s`}
          icon={<Activity size={13} aria-hidden />}
          color={CHART_CYAN}
        />
        <ScreenKpi
          data-testid="kpi-sessions"
          label="会话总数"
          value={loadingOverview ? '—' : formatCompactNumber(totalFlows)}
          unit="条"
          sub={`数据包 ${formatCompactNumber(totalPackets)}`}
          icon={<Network size={13} aria-hidden />}
          color="var(--tj-sev-low)"
        />
        <ScreenKpi
          data-testid="kpi-alerts"
          label="告警总数"
          value={loadingOverview ? '—' : formatNumber(kpi?.alerts_total ?? 0)}
          sub={`未处置 ${formatNumber(kpi?.alerts_open ?? 0)} · 严重 ${formatNumber(kpi?.alerts_critical ?? 0)}`}
          icon={<AlertTriangle size={13} aria-hidden />}
          color={CHART_CINNABAR}
          onClick={() => navigate('/alerts')}
        />
        <ScreenKpi
          data-testid="kpi-incidents"
          label="活跃事件"
          value={loadingOverview ? '—' : formatNumber(kpi?.incidents_active ?? 0)}
          sub={`新增 ${formatNumber(kpi?.incidents_new ?? 0)} · 高危告警 ${formatNumber(kpi?.alerts_high ?? 0)}`}
          icon={<Siren size={13} aria-hidden />}
          color={CHART_GOLD}
          onClick={() => navigate('/events')}
        />
        <ScreenKpi
          data-testid="kpi-assets"
          label="失陷风险资产"
          value={loadingOverview ? '—' : formatNumber(kpi?.assets_at_risk ?? 0)}
          unit={loadingOverview ? undefined : `/ ${formatNumber(kpi?.assets_total ?? 0)}`}
          sub={`失陷恶意文件 ${formatNumber(kpi?.files_malicious ?? 0)} · IOC 命中 ${formatNumber(kpi?.iocs_hits ?? 0)}`}
          icon={<ShieldAlert size={13} aria-hidden />}
          color="var(--tj-sev-high)"
          onClick={() => navigate('/assets')}
        />
        <ScreenKpi
          data-testid="kpi-probes"
          label="在线采集节点"
          value={loadingOverview ? '—' : `${formatNumber(kpi?.probes_online ?? 0)}`}
          unit={loadingOverview ? undefined : `/ ${formatNumber(kpi?.probes_total ?? 0)}`}
          sub={`启用 IOC ${formatNumber(kpi?.iocs_active ?? 0)} 条`}
          icon={<Radio size={13} aria-hidden />}
          color={CHART_OK}
          onClick={() => navigate('/distributed?tab=nodes')}
        />
      </div>

      {/* 主体三栏 */}
      {overviewError && !overview ? (
        <ScreenPanel title="总览数据不可用" tone="danger" className="flex-1">
          <ScreenError message={overviewError} onRetry={() => void overviewQ.refetch()} retrying={overviewQ.isFetching} />
        </ScreenPanel>
      ) : (
      <div className="tj-screen-grid tj-overview-main grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-12">
          {/* 左栏 */}
        <div className="tj-overview-col col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-3">
            <ScreenPanel
              title="告警等级分布"
              subtitle="按严重级"
              className="flex-[1.1]"
              bodyClassName="flex min-h-0 flex-1 flex-col justify-center px-2 pb-1"
              data-testid="overview-severity-panel"
            >
              <SeverityDonut
                key={chartRenderMode(loadingOverview, severityEmpty)}
                data={severityData}
                className="tj-overview-severity-donut"
                height="clamp(180px, 22vh, 238px)"
                loading={loadingOverview}
                empty={severityEmpty}
                emptyText="时间窗内暂无告警"
                centerLabel="告警"
                selected={selectedSeverity}
                onSelect={(sev) => {
                  const next = normalizeSeverity(sev);
                  setSelectedSeverity(next === selectedSeverity ? null : next);
                  if (sev) navigate(`/alerts?severity=${encodeURIComponent(next)}`);
                }}
              />
            </ScreenPanel>
            <ScreenPanel
              title="攻击来源 Top"
              subtitle="告警来源分布"
              className="flex-1"
              bodyClassName="min-h-0 flex-1 overflow-y-auto px-2 pb-2"
              data-testid="overview-sources-panel"
            >
              <TopBarList
                items={sourceItems}
                max={6}
                loading={loadingOverview}
                empty={sourceItems.length === 0}
                emptyText="暂无来源数据"
              />
            </ScreenPanel>
            <ScreenPanel
              title="Top 风险资产"
              subtitle="资产风险评分"
              tone="gold"
              className="flex-1"
              bodyClassName="min-h-0 flex-1 overflow-hidden px-3 pb-2"
              actions={
                <button
                  type="button"
                  onClick={() => navigate('/assets')}
                  className="inline-flex items-center gap-1 text-caption text-ink-3 transition-colors hover:text-cyan-400 focus-visible:outline-none"
                >
                  全部 <ArrowRight size={12} aria-hidden />
                </button>
              }
              data-testid="overview-risky-assets-panel"
            >
              {loadingOverview ? (
                <ScreenSkeleton rows={4} />
              ) : riskyAssets.length === 0 ? (
                <ScreenEmpty title="暂无风险资产" description="资产与告警关联后将在此按风险评分排序。" icon={<Database size={18} />} />
              ) : (
                <ul className="tj-screen-scroll flex h-full flex-col gap-1 overflow-y-auto">
                  {riskyAssets.slice(0, 5).map((a, i) => (
                    <li key={a.id}>
                      <button
                        type="button"
                        onClick={() => navigate(`/assets/${a.id}`)}
                        className="group flex w-full items-center gap-2.5 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                      >
                        <span className={cn(
                          'flex h-5 w-5 shrink-0 items-center justify-center rounded-sm font-mono text-[11px]',
                          i === 0 ? 'bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_22%,transparent)] text-cinnabar-400' : 'bg-bg-3 text-ink-3',
                        )}>
                          {i + 1}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="block truncate font-mono text-[13px] text-ink-1 group-hover:text-cyan-400">
                            {typeof a.ip === 'string' && a.ip ? a.ip : '—'}
                          </span>
                          <span className="block truncate text-caption text-ink-4">
                            {typeof a.hostname === 'string' && a.hostname ? a.hostname : '未知主机'} · 告警{' '}
                            {typeof a.alert_count === 'number' && Number.isFinite(a.alert_count) ? a.alert_count : 0}
                          </span>
                        </span>
                        <RiskScore score={typeof a.risk_score === 'number' && Number.isFinite(a.risk_score) ? a.risk_score : 0} size="sm" />
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </ScreenPanel>
          </div>

          {/* 中栏 */}
        <div className="tj-overview-col col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-5">
            <ScreenPanel
              title="流量趋势"
              eyebrow="TRAFFIC TREND"
              subtitle={`均速 ${formatBytes(avgRate)}/s`}
              className="flex-[1.25]"
              bodyClassName="min-h-0 flex-1 px-1.5 pb-1.5"
              actions={
                <div className="flex items-center gap-2">
                  <ScreenBadge tone="cyan">字节 · 会话</ScreenBadge>
                  <button
                    type="button"
                    aria-label="放大查看流量趋势"
                    title="详细查看流量趋势"
                    data-testid="overview-traffic-detail-open"
                    onClick={() => setDetailPanel('traffic')}
                    className="inline-flex h-6 items-center gap-1 rounded-sm border border-line-1 px-1.5 text-caption text-ink-3 transition-colors hover:border-line-2 hover:text-cyan-400 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                  >
                    <DetailViewIcon /> 详细
                  </button>
                </div>
              }
              error={trafficError}
              onRetry={() => void trafficQ.refetch()}
              retrying={trafficQ.isFetching}
              data-testid="overview-traffic-panel"
            >
              <ScreenChart
                option={trafficOption}
                height="100%"
                loading={trafficQ.isLoading && !traffic}
                empty={!traffic || trafficEmpty}
                emptyText="时间窗内暂无流量数据"
                ariaLabel="流量趋势图"
              />
            </ScreenPanel>
            <ScreenPanel
              title="告警与事件趋势"
              eyebrow="ALERT / INCIDENT TREND"
              className="flex-[0.85]"
              bodyClassName="min-h-0 flex-1 px-1.5 pb-1.5"
              actions={
                <button
                  type="button"
                  aria-label="放大查看告警与事件趋势"
                  title="详细查看告警与事件趋势"
                  data-testid="overview-trend-detail-open"
                  onClick={() => setDetailPanel('trend')}
                  className="inline-flex h-6 items-center gap-1 rounded-sm border border-line-1 px-1.5 text-caption text-ink-3 transition-colors hover:border-line-2 hover:text-cyan-400 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                >
                  <DetailViewIcon /> 详细
                </button>
              }
              data-testid="overview-trend-panel"
            >
              <ScreenChart
                option={trendOption}
                height="100%"
                loading={loadingOverview}
                empty={!overview || trendEmpty}
                emptyText="时间窗内暂无告警趋势"
                ariaLabel="告警与事件趋势图"
              />
            </ScreenPanel>
            <div className="grid min-h-0 flex-1 grid-cols-2 gap-3">
              <ScreenPanel
                title="攻击类型 Top"
                subtitle="告警类型"
                bodyClassName="min-h-0 flex-1 px-2 pb-2"
                data-testid="overview-alert-types-panel"
              >
                <TopBarList
                  items={alertTypeItems}
                  max={5}
                  loading={loadingOverview}
                  empty={alertTypeItems.length === 0}
                  emptyText="暂无攻击类型统计"
                />
              </ScreenPanel>
              <ScreenPanel
                title="应用协议分布"
                subtitle="按会话数"
                bodyClassName="min-h-0 flex-1 px-2 pb-2"
                actions={
                  <button
                    type="button"
                    onClick={() => navigate('/search?scope=flows')}
                    className="inline-flex items-center gap-1 text-caption text-ink-3 transition-colors hover:text-cyan-400 focus-visible:outline-none"
                  >
                    全流量 <ArrowRight size={12} aria-hidden />
                  </button>
                }
                data-testid="overview-app-protocol-panel"
              >
                {trafficError ? (
                  <ScreenError message={trafficError} onRetry={() => void trafficQ.refetch()} retrying={trafficQ.isFetching} />
                ) : (
                  <TopBarList
                    items={appProtoItems}
                    max={5}
                    loading={trafficQ.isLoading && !traffic}
                    empty={appProtoItems.length === 0}
                    emptyText="暂无协议分布数据"
                  />
                )}
              </ScreenPanel>
            </div>
          </div>

          {/* 右栏 */}
        <div className="tj-overview-col col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-4">
            <ScreenPanel
              title="实时告警流"
              eyebrow="LIVE ALERT STREAM"
              className="flex-[1.35]"
              tone="danger"
              bodyClassName="min-h-0 flex-1"
              actions={
                <div className="flex items-center gap-2">
                  <span
                    className={cn(
                      'inline-flex items-center gap-1.5 font-mono text-[11px] tracking-[0.08em]',
                      wsRealTime ? 'text-ok' : 'text-ink-4',
                    )}
                    title={wsRealTime ? 'WebSocket 实时通道已连接，新告警即时注入' : 'WebSocket 未连接，将依赖 15s 软刷新'}
                  >
                    <span className={cn('h-1.5 w-1.5 rounded-full', wsRealTime ? 'bg-ok tj-live-dot' : 'bg-ink-4')} aria-hidden />
                    {wsRealTime ? '实时' : '轮询'}
                  </span>
                  <button
                    type="button"
                    onClick={() => navigate('/alerts')}
                    className="inline-flex items-center gap-1 text-caption text-ink-3 transition-colors hover:text-cyan-400 focus-visible:outline-none"
                  >
                    告警中心 <ArrowRight size={12} aria-hidden />
                  </button>
                </div>
              }
              data-testid="overview-alerts-panel"
            >
              <AlertStream
                alerts={mergedAlerts}
                loading={loadingOverview}
                error={overviewError}
                flashIds={flashIds}
                onRetry={() => void overviewQ.refetch()}
                retrying={overviewQ.isFetching}
              />
            </ScreenPanel>
            <ScreenPanel
              title="重点威胁事件"
              eyebrow="INCIDENT ROTATION"
              tone="gold"
              className="flex-1"
              bodyClassName="min-h-0 flex-1"
              actions={
                <button
                  type="button"
                  onClick={() => navigate('/events')}
                  className="inline-flex items-center gap-1 text-caption text-ink-3 transition-colors hover:text-cyan-400 focus-visible:outline-none"
                >
                  事件工作台 <ArrowRight size={12} aria-hidden />
                </button>
              }
              data-testid="overview-incidents-panel"
            >
              <IncidentCarousel incidents={overview?.recent_incidents ?? []} loading={loadingOverview} />
            </ScreenPanel>
          </div>
        </div>
      )}

      <ScreenDetailDialog
        open={detailPanel === 'traffic'}
        title="流量趋势 · 详细查看"
        eyebrow="TRAFFIC TREND / DETAIL"
        onClose={() => setDetailPanel(null)}
        testId="overview-traffic-detail"
        panelClassName="max-w-[1320px]"
      >
        <ScreenChart
          option={trafficOption}
          height={520}
          loading={trafficQ.isLoading && !traffic}
          empty={!traffic || trafficEmpty}
          emptyText="时间窗内暂无流量数据"
          ariaLabel="流量趋势图（详细查看）"
        />
      </ScreenDetailDialog>
      <ScreenDetailDialog
        open={detailPanel === 'trend'}
        title="告警与事件趋势 · 详细查看"
        eyebrow="ALERT / INCIDENT TREND / DETAIL"
        onClose={() => setDetailPanel(null)}
        testId="overview-trend-detail"
        panelClassName="max-w-[1320px]"
      >
        <ScreenChart
          option={trendOption}
          height={520}
          loading={loadingOverview}
          empty={!overview || trendEmpty}
          emptyText="时间窗内暂无告警趋势"
          ariaLabel="告警与事件趋势图（详细查看）"
        />
      </ScreenDetailDialog>
    </div>
  );
}
