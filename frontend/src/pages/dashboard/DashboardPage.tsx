import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BellRing,
  Crosshair,
  Database,
  FileWarning,
  Gauge,
  MonitorUp,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  Siren,
  Radar,
} from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import { systemOpsApi } from '@/api/ops/system';
import {
  CHART_CINNABAR,
  CHART_CYAN,
  CHART_GOLD,
  SeverityDonut,
  TopBarList,
  TrendChart,
} from '@/charts';
import { Button } from '@/components/ui/Button';
import { Tag } from '@/components/ui/Tag';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { PageHeader } from '@/components/domain/PageHeader';
import { SectionCard } from '@/components/domain/SectionCard';
import { StatCard } from '@/components/domain/StatCard';
import { SeverityBadge, normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { StatusPill } from '@/components/domain/StatusPill';
import { RiskScore } from '@/components/domain/RiskScore';
import { OpsErrorBanner } from '@/components/ops/common';
import { errorMessage } from '@/api/client';
import {
  CAPTURE_HEALTH_STATUS_LABEL,
  captureHealthFromStatus,
  collectCaptureReasons,
  describeCaptureReason,
  effectiveCaptureHealthStatus,
  useCaptureHealth,
} from '@/pages/capture/captureHealth';
import { useWsEvent, useWsStatus } from '@/realtime/hooks';
import { usePrefersReducedMotion, useScreenWindow } from '@/pages/screen/hooks';
import { dashboardOverviewQueryInterval, REALTIME_WINDOW } from '@/pages/screen/realtime';
import { REALTIME_STATUS_QUERY_KEY } from '@/pages/screen/components/RealtimeStatusBar';
import { SCREEN_WINDOWS, type ScreenWindow } from '@/types/screen';
import { formatBytes, formatCompactNumber, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { asArray, asRecord } from '@/lib/arrays';
import { cn } from '@/lib/cn';
import { DashboardRealtimeStatus } from './DashboardRealtimeStatus';
import { DashboardOverviewFreshness } from './DashboardOverviewFreshness';

interface LiveTick {
  alerts_last_hour?: number;
  active_incidents?: number;
  probes_online?: number;
  flows_per_sec?: number;
  generated_at?: string;
}

const DASH_WINDOWS: ScreenWindow[] = SCREEN_WINDOWS.map((w) => w.key);

function healthTone(status: string): 'ok' | 'warn' | 'danger' | 'neutral' {
  const s = status.toLowerCase();
  if (['ok', 'healthy', 'up', 'running', 'online'].includes(s)) return 'ok';
  if (['degraded', 'warn', 'warning', 'unknown', 'simulated'].includes(s)) return 'warn';
  if (['error', 'down', 'failed', 'offline'].includes(s)) return 'danger';
  return 'neutral';
}

/** 公开 /health 的组件值可能是字符串或 {status} 对象；统一提取状态文本，不把未知对象当正常。 */
function componentStatus(value: unknown): string {
  if (typeof value === 'string') return value;
  if (typeof value === 'boolean') return value ? 'ok' : 'down';
  if (value && typeof value === 'object' && 'status' in value) {
    const s = (value as Record<string, unknown>).status;
    if (typeof s === 'string' && s) return s;
  }
  return 'unknown';
}

function captureStatusTone(status: string): 'ok' | 'warn' | 'danger' | 'neutral' {
  if (status === 'ready') return 'ok';
  if (status === 'degraded') return 'warn';
  if (status === 'unavailable') return 'danger';
  return 'neutral';
}

function sourceLabel(source: string): string {
  const map: Record<string, string> = {
    ids: 'IDS 入侵检测',
    av: 'AV 病毒检测',
    anomaly: '异常检测',
    behavior: '行为分析',
    intel: '威胁情报',
    sandbox: '沙箱分析',
    correlation: '关联引擎',
    manual: '人工创建',
  };
  return map[source] ?? source;
}

export default function DashboardPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [win, setWin] = useScreenWindow('realtime');
  const winRef = useRef(win);
  winRef.current = win;
  const reduced = usePrefersReducedMotion();
  const wsStatus = useWsStatus();
  const [tick, setTick] = useState<LiveTick | null>(null);
  const [tickAt, setTickAt] = useState<number>(() => Date.now());
  const [, setNow] = useState<number>(() => Date.now());

  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  const overviewQ = useQuery({
    queryKey: ['screen', 'dashboard', 'overview', win],
    queryFn: ({ signal }) => dashboardsApi.overview(win, signal),
    // 实时窗口每次都要新快照（0 缓存）；其他窗口保留既有 10s staleTime。
    staleTime: win === REALTIME_WINDOW ? 0 : 10_000,
    // 实时窗口 3s 轮询（refresh_after_ms 归一化到 2s–10s、失败指数退避、隐藏暂停、不重叠）；其他窗口 30s 兜底。
    refetchInterval: (query) => dashboardOverviewQueryInterval(win, query, { paused: false }),
    refetchIntervalInBackground: false,
    retry: 1,
  });
  const servicesQ = useQuery({
    queryKey: ['screen', 'dashboard', 'services'],
    queryFn: () => systemOpsApi.services(),
    staleTime: 20_000,
    retry: 1,
  });
  // 真实采集健康：消费公开 /health（components.capture），不再使用 overview.health 的硬编码摘要
  const healthQ = useCaptureHealth();
  const captureHealth = captureHealthFromStatus(healthQ.data);
  const captureStatus = healthQ.error && !healthQ.data ? 'unavailable' : effectiveCaptureHealthStatus(captureHealth);
  const captureStatusLabel = CAPTURE_HEALTH_STATUS_LABEL[captureStatus] ?? captureStatus;
  const captureReasons = collectCaptureReasons(captureHealth);

  useWsEvent('stats.tick', (event) => {
    const data = (event.data ?? {}) as LiveTick;
    setTick(data);
    setTickAt(Date.now());
  });

  const invTimer = useRef<number | null>(null);
  useWsEvent(
    [
      'stats.tick',
      'alert.created',
      'alert.updated',
      'incident.created',
      'incident.updated',
      'attack_chain.updated',
      'capture.status',
      'probe.status',
    ],
    () => {
      if (invTimer.current !== null) return;
      invTimer.current = window.setTimeout(() => {
        invTimer.current = null;
        // 仅实时窗口由 WS 事件驱动总览失效；非实时窗口按 30s 轮询（T78：切到 24h 后不再被 stats.tick 拉成 3–5s 刷新）
        if (winRef.current === REALTIME_WINDOW) {
          void qc.invalidateQueries({ queryKey: ['screen', 'dashboard'] });
        }
        // 实时状态区（告警新增/活跃事件/采集状态）与总览同步失效，不等待下一次 3s 轮询。
        void qc.invalidateQueries({ queryKey: REALTIME_STATUS_QUERY_KEY });
      }, 900);
    },
  );
  useEffect(() => () => { if (invTimer.current !== null) window.clearTimeout(invTimer.current); }, []);

  const data = overviewQ.data;
  const kpi = data?.kpi;
  const loading = overviewQ.isLoading;
  const refreshing = overviewQ.isFetching || servicesQ.isFetching || healthQ.isFetching;
  const err = overviewQ.error;

  const trends = useMemo(() => asArray<NonNullable<typeof data>['trends'][number]>(data?.trends).map((p) => ({ bucket: p.bucket, alerts: p.alerts, incidents: p.incidents })), [data?.trends]);
  const alertTypeItems = useMemo(
    () => asArray<NonNullable<typeof data>['top_alert_types'][number]>(data?.top_alert_types).slice(0, 7).map((t) => ({ key: t.alert_type, label: t.alert_type, value: t.count, color: CHART_CINNABAR })),
    [data?.top_alert_types],
  );
  const sourceItems = useMemo(
    () => asArray<NonNullable<typeof data>['top_sources'][number]>(data?.top_sources).slice(0, 7).map((t) => ({ key: t.source, label: sourceLabel(t.source), value: t.count, color: CHART_CYAN })),
    [data?.top_sources],
  );
  const healthComponents = useMemo(() => {
    const comps = asRecord(healthQ.data?.components);
    const rows: { key: string; label: string; value: string; tone: 'ok' | 'warn' | 'danger' | 'neutral' }[] = [];
    const labels: Record<string, string> = { database: '数据库', capture: '采集解析', scheduler: '调度器', websocket: '实时通道', detection: '检测引擎', storage: '存储' };
    for (const [k, v] of Object.entries(comps)) {
      if (k === 'ws_connections' || k === 'probes') continue;
      if (k === 'capture') {
        rows.push({ key: k, label: labels[k] ?? k, value: captureStatusLabel, tone: captureStatusTone(captureStatus) });
        continue;
      }
      const s = componentStatus(v);
      rows.push({ key: k, label: labels[k] ?? k, value: s, tone: healthTone(s) });
    }
    return rows;
  }, [healthQ.data, captureStatus, captureStatusLabel]);
  const wsConns = useMemo(() => {
    const comps = asRecord(healthQ.data?.components);
    const ws = comps.websocket;
    const fromWs = ws && typeof ws === 'object' ? (ws as Record<string, unknown>).connections : undefined;
    return Number(fromWs ?? comps.ws_connections ?? 0);
  }, [healthQ.data]);
  const overallHealth = healthQ.error && !healthQ.data ? 'unavailable' : String(healthQ.data?.status ?? 'unknown');
  const overallTone = overallHealth === 'ready'
    ? 'ok'
    : overallHealth === 'degraded'
      ? 'warn'
      : overallHealth === 'unavailable'
        ? 'danger'
        : healthTone(overallHealth);

  const refreshAll = () => {
    void overviewQ.refetch();
    void servicesQ.refetch();
    void healthQ.refetch();
  };

  const liveChips: { label: string; value: string }[] = tick
    ? [
        { label: '近 1h 告警', value: formatNumber(tick.alerts_last_hour ?? 0) },
        { label: '活跃事件', value: formatNumber(tick.active_incidents ?? 0) },
        { label: '在线探针', value: formatNumber(tick.probes_online ?? 0) },
        { label: '流速率', value: `${Number(tick.flows_per_sec ?? 0).toFixed(2)} /s` },
      ]
    : [];

  return (
    <div className="flex min-w-0 flex-col gap-4" data-testid="dashboard-page">
      <PageHeader
        title="总览"
        icon={<Gauge size={20} />}
        description="全局态势一屏掌握：KPI、告警趋势、严重级分布、Top 风险与系统健康。数据经实时通道自动刷新；实时窗口查看最近 60 秒态势。"
        meta={
          <span className="flex flex-wrap items-center gap-2">
            <Tag tone="cyan">GET /api/v1/dashboards/overview</Tag>
            <span className="tj-nums">时间窗 {SCREEN_WINDOWS.find((w) => w.key === win)?.long ?? win}</span>
            {win === REALTIME_WINDOW ? (
              <DashboardOverviewFreshness
                updatedAt={data ? overviewQ.dataUpdatedAt || null : null}
                isError={overviewQ.isError}
              />
            ) : data?.generated_at ? (
              <span>快照 {formatDateTime(data.generated_at)}</span>
            ) : null}
            {data?.degraded ? <Tag tone="gold">降级数据</Tag> : null}
          </span>
        }
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex items-center gap-1 rounded-sm border border-line bg-bg-2 p-0.5" role="group" aria-label="时间窗">
              {DASH_WINDOWS.map((w) => {
                const active = win === w;
                const isRealtime = w === REALTIME_WINDOW;
                const meta = SCREEN_WINDOWS.find((item) => item.key === w);
                return (
                  <button
                    key={w}
                    type="button"
                    data-window={w}
                    data-testid={isRealtime ? 'dashboard-window-realtime' : undefined}
                    onClick={() => setWin(w)}
                    aria-pressed={active}
                    title={meta?.long ?? w}
                    className={cn(
                      'inline-flex items-center gap-1 rounded-sm px-2 py-1 font-mono text-caption uppercase transition-colors',
                      active ? 'bg-cyan-500/15 text-cyan-300' : 'text-ink-3 hover:text-ink-1',
                    )}
                  >
                    {isRealtime ? (
                      <span
                        aria-hidden
                        className={cn('inline-block h-1.5 w-1.5 rounded-full', active ? 'bg-ok' : 'bg-ok/60', active && !reduced && 'tj-rt-pulse')}
                      />
                    ) : null}
                    {isRealtime ? meta?.label ?? '实时' : w}
                  </button>
                );
              })}
            </div>
            <Button variant="secondary" size="sm" icon={<RefreshCw size={14} className={refreshing ? 'animate-spin' : undefined} />} onClick={refreshAll} disabled={refreshing}>
              刷新
            </Button>
            <Button variant="primary" size="sm" icon={<MonitorUp size={14} />} onClick={() => navigate('/screen/overview')}>
              态势大屏
            </Button>
          </div>
        }
      />

      {err ? (
        <OpsErrorBanner
          error={err}
          title={data ? '总览刷新失败，已保留上次成功快照' : '总览数据加载失败'}
          onRetry={() => void overviewQ.refetch()}
        />
      ) : null}

      {/* 常驻实时状态区：独立于时间窗，3s 轮询 /dashboards/realtime-status，失败退避并保留上次快照 */}
      <DashboardRealtimeStatus />

      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-sm border border-line bg-bg-2/70 px-3 py-2 text-body-sm" data-testid="dashboard-live-strip">
        <span className="flex items-center gap-1.5">
          <span className={cn('inline-block h-2 w-2 rounded-full', wsStatus === 'connected' ? 'bg-ok' : wsStatus === 'reconnecting' ? 'bg-gold' : 'bg-ink-4')} />
          <span className="text-ink-2">{wsStatus === 'connected' ? '实时通道已连接' : wsStatus === 'reconnecting' ? '实时通道重连中' : '实时通道未连接'}</span>
        </span>
        {liveChips.length > 0 ? (
          liveChips.map((c) => (
            <span key={c.label} className="flex items-center gap-1.5 text-ink-3">
              {c.label}
              <b className="tj-nums font-mono text-cyan-300">{c.value}</b>
            </span>
          ))
        ) : (
          <span className="text-ink-4">等待实时统计推送（stats.tick）…</span>
        )}
        {tick?.generated_at ? (
          <span className="ml-auto text-caption text-ink-4 tj-nums">推送于 {formatRelativeTime(tickAt)}</span>
        ) : null}
      </div>

      {/* KPI 行 */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 2xl:grid-cols-6" data-testid="dashboard-kpi-row">
        <StatCard
          label="告警总数"
          icon={<BellRing size={16} />}
          tone="cyan"
          loading={loading}
          value={kpi ? formatNumber(kpi.alerts_total) : '—'}
          unit={kpi ? '条' : undefined}
          hint={kpi ? `待处置 ${formatNumber(kpi.alerts_open)} · 严重 ${formatNumber(kpi.alerts_critical)} / 高危 ${formatNumber(kpi.alerts_high)}` : undefined}
          onClick={() => navigate('/alerts')}
        />
        <StatCard
          label="活跃事件"
          icon={<Siren size={16} />}
          tone="cinnabar"
          loading={loading}
          value={kpi ? formatNumber(kpi.incidents_active) : '—'}
          unit={kpi ? '起' : undefined}
          hint={kpi ? `新建 ${formatNumber(kpi.incidents_new)} · 详情见事件工作台` : undefined}
          onClick={() => navigate('/events')}
        />
        <StatCard
          label="采集流量"
          icon={<Activity size={16} />}
          tone="cyan"
          loading={loading}
          value={kpi ? formatBytes(kpi.bytes_total) : '—'}
          hint={kpi ? `${formatNumber(kpi.flows_total)} 条流 · ${formatCompactNumber(kpi.packets_total)} 包` : undefined}
          onClick={() => navigate('/capture')}
        />
        <StatCard
          label="风险资产"
          icon={<ShieldAlert size={16} />}
          tone="gold"
          loading={loading}
          value={kpi ? `${formatNumber(kpi.assets_at_risk)} / ${formatNumber(kpi.assets_total)}` : '—'}
          hint="存在活跃告警或高风险评分的资产"
          onClick={() => navigate('/assets')}
        />
        <StatCard
          label="在线探针"
          icon={<Network size={16} />}
          tone="ok"
          loading={loading}
          value={kpi ? `${formatNumber(kpi.probes_online)} / ${formatNumber(kpi.probes_total)}` : '—'}
          hint="分布式采集节点在线状态"
          onClick={() => navigate('/distributed')}
        />
        <StatCard
          label="失陷文件"
          icon={<FileWarning size={16} />}
          tone="neutral"
          loading={loading}
          value={kpi ? formatNumber(kpi.files_malicious) : '—'}
          unit={kpi ? '个' : undefined}
          hint={kpi ? `活跃 IOC ${formatNumber(kpi.iocs_active)} · 命中 ${formatNumber(kpi.iocs_hits)}` : undefined}
          onClick={() => navigate('/intel')}
        />
      </div>

      {/* 主图区 */}
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <SectionCard
          title="告警与事件趋势"
          description="按时间桶统计的告警与事件数量变化"
          className="xl:col-span-8"
          actions={<Tag tone="outline">{SCREEN_WINDOWS.find((w) => w.key === win)?.long ?? win}</Tag>}
        >
          {loading ? (
            <Skeleton className="h-[280px] w-full" />
          ) : (
            <TrendChart
              data={trends}
              series={[
                { key: 'alerts', name: '告警', color: CHART_CINNABAR, type: 'bar', area: false },
                { key: 'incidents', name: '事件', color: CHART_GOLD, type: 'line' },
              ]}
              xKey="bucket"
              height={280}
              empty={trends.length === 0 || trends.every((t) => !t.alerts && !t.incidents)}
              emptyText="当前时间窗内暂无告警或事件"
              animate={!reduced}
              valueFormatter={(v) => formatNumber(v)}
            />
          )}
        </SectionCard>
        <SectionCard
          title="严重级分布"
          description="点击扇区查看对应严重级告警"
          className="xl:col-span-4"
        >
          {loading ? (
            <Skeleton className="h-[260px] w-full" />
          ) : (
            <SeverityDonut
              data={asArray<NonNullable<typeof data>['severity_distribution'][number]>(data?.severity_distribution)}
              height={260}
              animate={!reduced}
              onSelect={(sev) => navigate(`/alerts?severity=${encodeURIComponent(normalizeSeverity(sev))}`)}
            />
          )}
          <div className="mt-2 flex flex-wrap gap-1.5 border-t border-line/70 pt-3">
            {asArray<NonNullable<typeof data>['severity_distribution'][number]>(data?.severity_distribution).map((s) => (
              <button
                key={s.severity}
                type="button"
                className="inline-flex items-center gap-1 rounded-sm border border-line bg-bg-2 px-1.5 py-0.5 text-caption text-ink-3 hover:border-cyan-500/40 hover:text-ink-1"
                onClick={() => navigate(`/alerts?severity=${encodeURIComponent(normalizeSeverity(s.severity))}`)}
              >
                {severityLabel(normalizeSeverity(s.severity))}
                <b className="tj-nums font-mono text-ink-1">{formatNumber(s.count)}</b>
              </button>
            ))}
          </div>
        </SectionCard>
      </div>

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <SectionCard
          title="攻击来源 Top"
          description="按告警数量排序的检测来源"
          className="xl:col-span-4"
        >
          {loading ? <Skeleton className="h-44 w-full" /> : <TopBarList items={sourceItems} max={7} emptyText="暂无来源统计" />}
        </SectionCard>
        <SectionCard
          title="告警类型 Top"
          description="按告警类型聚合（alert_type）"
          className="xl:col-span-4"
        >
          {loading ? <Skeleton className="h-44 w-full" /> : <TopBarList items={alertTypeItems} max={7} emptyText="暂无告警类型统计" />}
        </SectionCard>
        <SectionCard
          title="系统健康"
          description="公开 /health 的组件状态 · 采集健康为实时判定"
          className="xl:col-span-4"
          actions={
            <Tag tone={overallTone === 'ok' ? 'ok' : overallTone === 'danger' ? 'cinnabar' : overallTone === 'warn' ? 'gold' : 'neutral'}>
              {overallHealth}
            </Tag>
          }
        >
          {loading ? (
            <Skeleton className="h-44 w-full" />
          ) : (
            <div className="flex flex-col gap-3" data-testid="dashboard-health">
              <div className="grid grid-cols-2 gap-2">
                {healthComponents.length === 0 ? (
                  healthQ.isLoading ? (
                    <div className="col-span-2 text-body-sm text-ink-4">正在读取系统健康（/health）…</div>
                  ) : (
                    <div className="col-span-2 text-body-sm text-ink-4">健康组件信息不可用{healthQ.error ? `：${errorMessage(healthQ.error, '请求失败')}` : ''}</div>
                  )
                ) : (
                  healthComponents.map((c) => (
                    <div key={c.key} className="flex items-center justify-between gap-2 rounded-sm border border-line/70 bg-bg-2/60 px-2.5 py-1.5">
                      <span className="text-body-sm text-ink-2">{c.label}</span>
                      <span className="flex min-w-0 items-center gap-1.5 font-mono text-caption">
                        <span className={cn('h-1.5 w-1.5 shrink-0 rounded-full', c.tone === 'ok' ? 'bg-ok' : c.tone === 'warn' ? 'bg-gold' : c.tone === 'danger' ? 'bg-cinnabar' : 'bg-ink-4')} />
                        <span className={cn('truncate', c.tone === 'ok' ? 'text-ok' : c.tone === 'warn' ? 'text-gold' : c.tone === 'danger' ? 'text-cinnabar' : 'text-ink-3')} title={c.value}>{c.value}</span>
                      </span>
                    </div>
                  ))
                )}
              </div>
              <div className="rounded-sm border border-line-1 bg-bg-1/50 px-2.5 py-2" data-testid="dashboard-capture-health" data-capture-status={captureStatus}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-body-sm font-medium text-ink-1">
                    <Activity size={13} className="text-cyan-400" aria-hidden="true" /> 采集健康
                  </span>
                  <span className="flex items-center gap-1.5">
                    {captureHealth?.simulated ? <Tag tone="gold">模拟</Tag> : null}
                    <span data-testid="dashboard-capture-status" data-status={captureStatus}>
                      <Tag tone={captureStatus === 'ready' ? 'ok' : captureStatus === 'degraded' ? 'gold' : captureStatus === 'unavailable' ? 'cinnabar' : 'neutral'}>{captureStatusLabel}</Tag>
                    </span>
                  </span>
                </div>
                {captureHealth ? (
                  <div className="mt-1.5 space-y-1 text-caption text-ink-3">
                    <div>
                      模式 {captureHealth.mode ?? '—'} · {captureReasons.length > 0 ? `原因：${captureReasons.map((c) => describeCaptureReason(c).label).join('、')}` : captureStatus === 'ready' ? '实时采集运行正常，近期有流量包' : '未返回降级原因码'}
                    </div>
                    {captureReasons.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {captureReasons.map((code) => (
                          <span key={code} className="rounded-sm border border-line px-1 font-mono text-[10px] text-ink-4" title={describeCaptureReason(code).advice}>{code}</span>
                        ))}
                      </div>
                    ) : null}
                    {healthQ.error ? (
                      <div className="text-gold">健康刷新失败，保留上次快照（{formatDateTime(captureHealth.evaluated_at)}）：{errorMessage(healthQ.error, '请求失败')}</div>
                    ) : (
                      <div>评估于 {formatDateTime(captureHealth.evaluated_at)}</div>
                    )}
                  </div>
                ) : (
                  <div className="mt-1.5 text-caption text-ink-3">
                    {healthQ.isLoading ? '正在读取采集健康…' : healthQ.error ? `采集健康获取失败：${errorMessage(healthQ.error, '请求失败')}，无法确认是否正常。` : '未返回可识别的采集健康明细，无法确认是否正常。'}
                  </div>
                )}
                <button type="button" className="mt-1.5 text-caption text-cyan-300 hover:text-cyan-200" onClick={() => navigate('/capture')}>
                  查看采集健康与任务 →
                </button>
              </div>
              <div className="flex items-center gap-2 text-caption text-ink-4">
                <Radar size={12} /> WS 连接数 <b className="tj-nums font-mono text-ink-2">{formatNumber(wsConns)}</b>
              </div>
              {servicesQ.isError ? (
                <div className="text-caption text-ink-4">平台服务状态暂不可用：{errorMessage(servicesQ.error, '请求失败')}</div>
              ) : (
                <ul className="flex flex-col gap-1.5 border-t border-line/70 pt-2.5">
                  {asArray<NonNullable<typeof servicesQ.data>['items'][number]>(servicesQ.data?.items).slice(0, 4).map((svc) => (
                    <li key={svc.name} className="flex items-center justify-between gap-2 text-body-sm">
                      <span className="flex min-w-0 items-center gap-1.5">
                        <Server size={13} className="shrink-0 text-ink-4" />
                        <span className="truncate text-ink-2" title={svc.display_name || svc.name}>{svc.display_name || svc.name}</span>
                        {svc.simulated ? <Tag tone="gold">模拟</Tag> : null}
                      </span>
                      <span className={cn('shrink-0 font-mono text-caption', svc.status === 'running' ? 'text-ok' : 'text-ink-3')}>{svc.status}</span>
                    </li>
                  ))}
                  {!servicesQ.isLoading && asArray(servicesQ.data?.items).length === 0 ? (
                    <li className="text-caption text-ink-4">未获取到服务信息</li>
                  ) : null}
                </ul>
              )}
              <button type="button" className="self-start text-caption text-cyan-300 hover:text-cyan-200" onClick={() => navigate('/system?tab=services')}>
                前往系统服务管理 →
              </button>
            </div>
          )}
        </SectionCard>
      </div>

      {/* 最近告警 + 事件 / 风险资产 */}
      <div className="grid grid-cols-1 gap-3 xl:grid-cols-12">
        <SectionCard
          title="最新告警"
          description="最近产生的告警（按时间倒序）"
          className="xl:col-span-7"
          actions={
            <Button variant="ghost" size="sm" iconRight={<ArrowRight size={13} />} onClick={() => navigate('/alerts')}>
              全部告警
            </Button>
          }
        >
          {loading ? (
            <div className="flex flex-col gap-2">{[0, 1, 2, 3, 4].map((i) => <Skeleton key={i} className="h-11 w-full" />)}</div>
          ) : asArray<NonNullable<typeof data>['recent_alerts'][number]>(data?.recent_alerts).length === 0 ? (
            <EmptyState title="暂无告警" description="当前时间窗内没有产生告警。" compact icon={<BellRing size={18} />} />
          ) : (
            <ul className="flex flex-col divide-y divide-line/60" data-testid="dashboard-recent-alerts">
              {asArray<NonNullable<typeof data>['recent_alerts'][number]>(data?.recent_alerts).slice(0, 6).map((a) => (
                <li key={a.id}>
                  <button
                    type="button"
                    className="group flex w-full items-start gap-3 px-1 py-2.5 text-left transition-colors hover:bg-cyan-500/5"
                    onClick={() => navigate(`/alerts/${a.id}`)}
                  >
                    <span className="mt-0.5 shrink-0"><SeverityBadge severity={a.severity} /></span>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-body-sm font-medium text-ink-1 group-hover:text-cyan-200" title={a.title}>{a.title}</span>
                      <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-caption text-ink-4">
                        {(a.src_ip || a.dst_ip) ? (
                          <span className="tj-nums font-mono text-ink-3">{a.src_ip ?? '—'}{' → '}{a.dst_ip ?? '—'}{a.dst_port ? `:${a.dst_port}` : ''}</span>
                        ) : null}
                        <span>{a.source || a.engine || 'unknown'}</span>
                        <span>{formatRelativeTime(a.created_at)}</span>
                      </span>
                    </span>
                    <span className="mt-0.5 shrink-0"><StatusPill status={a.status} /></span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </SectionCard>

        <div className="flex min-w-0 flex-col gap-3 xl:col-span-5">
          <SectionCard
            title="重点事件"
            description="当前活跃与最近关联的安全事件"
            actions={
              <Button variant="ghost" size="sm" iconRight={<ArrowRight size={13} />} onClick={() => navigate('/events')}>
                事件工作台
              </Button>
            }
          >
            {loading ? (
              <Skeleton className="h-24 w-full" />
            ) : asArray<NonNullable<typeof data>['recent_incidents'][number]>(data?.recent_incidents).length === 0 ? (
              <EmptyState title="暂无安全事件" description="告警升级或关联聚合后会在此展示。" compact icon={<Siren size={18} />} />
            ) : (
              <ul className="flex flex-col divide-y divide-line/60" data-testid="dashboard-recent-incidents">
                {asArray<NonNullable<typeof data>['recent_incidents'][number]>(data?.recent_incidents).slice(0, 4).map((inc) => (
                  <li key={inc.id}>
                    <button
                      type="button"
                      className="group flex w-full items-start gap-3 px-1 py-2.5 text-left hover:bg-cyan-500/5"
                      onClick={() => navigate(`/events/${inc.id}`)}
                    >
                      <span className="mt-0.5 shrink-0"><SeverityBadge severity={inc.severity} /></span>
                      <span className="min-w-0 flex-1">
                        <span className="block truncate text-body-sm font-medium text-ink-1 group-hover:text-cyan-200" title={inc.title}>{inc.title}</span>
                        <span className="mt-0.5 flex flex-wrap items-center gap-x-2 text-caption text-ink-4">
                          <span className="font-mono">{inc.incident_uid ?? `#${inc.id}`}</span>
                          {typeof inc.risk_score === 'number' ? <RiskScore score={inc.risk_score} size="sm" /> : null}
                          <span>告警 {inc.alert_count ?? 0}</span>
                          <span>{formatRelativeTime(inc.last_seen)}</span>
                        </span>
                      </span>
                      <span className="mt-0.5 shrink-0"><StatusPill status={inc.status} /></span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>
          <SectionCard
            title="Top 风险资产"
            description="按风险评分排序的资产"
            actions={
              <Button variant="ghost" size="sm" iconRight={<ArrowRight size={13} />} onClick={() => navigate('/assets')}>
                资产中心
              </Button>
            }
          >
            {loading ? (
              <Skeleton className="h-24 w-full" />
            ) : asArray<NonNullable<typeof data>['top_risky_assets'][number]>(data?.top_risky_assets).length === 0 ? (
              <EmptyState title="暂无风险资产" description="资产与告警关联后将在此按风险评分排序。" compact icon={<Crosshair size={18} />} />
            ) : (
              <ul className="flex flex-col divide-y divide-line/60" data-testid="dashboard-risky-assets">
                {asArray<NonNullable<typeof data>['top_risky_assets'][number]>(data?.top_risky_assets).slice(0, 5).map((asset) => (
                  <li key={asset.id}>
                    <button
                      type="button"
                      className="group flex w-full items-center gap-3 px-1 py-2 text-left hover:bg-cyan-500/5"
                      onClick={() => navigate(`/assets/${asset.id}`)}
                    >
                      <Database size={14} className="shrink-0 text-ink-4" />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-body-sm text-ink-1 group-hover:text-cyan-200">{asset.ip}</span>
                        <span className="block truncate text-caption text-ink-4">{asset.hostname || '未知主机名'} · 告警 {asset.alert_count ?? 0}</span>
                      </span>
                      {typeof asset.risk_score === 'number' ? <RiskScore score={asset.risk_score} size="sm" showLabel /> : <span className="text-caption text-ink-4">—</span>}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </SectionCard>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-sm border border-line/70 bg-bg-2/40 px-3 py-2 text-caption text-ink-4">
        <span className="flex items-center gap-1"><AlertTriangle size={12} /> 数据源：GET /api/v1/dashboards/overview（{SCREEN_WINDOWS.find((w) => w.key === win)?.long ?? win}）</span>
        <span>
          WS 事件到达后 900ms 自动刷新 · {win === REALTIME_WINDOW ? '实时窗口 3s 轮询' : '其他窗口 30s 轮询'}兜底
        </span>
        <span>实时状态区每 3s 轮询（页面隐藏暂停；失败指数退避并标陈旧）</span>
        <span>下次刷新前保留上次快照</span>
      </div>
    </div>
  );
}
