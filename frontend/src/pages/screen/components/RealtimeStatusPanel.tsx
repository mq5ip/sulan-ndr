// T62：控制台总览常驻「实时状态」面板（复用 T61 的实时状态派生/格式化与查询 hook）。
// 语义与底栏一致：仅后端 status=live + capture.ready + WS 可用才显示「实时」；陈旧/失败保留旧快照并标注，不伪造实时数字。
import { BellRing, Clock, Cpu, Gauge, Network, ShieldAlert, Wifi } from 'lucide-react';
import type { ReactNode } from 'react';
import { usePrefersReducedMotion } from '@/pages/screen/hooks';
import {
  deriveRealtimeStatus,
  formatBps,
  formatFlowsPerMinute,
  formatLatestAlertAt,
  formatOptionalNumber,
  formatPacketsBrief,
  formatProbes,
  realtimeReasonGuide,
  type RealtimeStatusPhase,
} from '@/pages/screen/realtime';
import type { RealtimeStatusResponse } from '@/types/screen';
import { formatTime } from '@/lib/format';
import { cn } from '@/lib/cn';

const PHASE_DOT: Record<RealtimeStatusPhase, string> = {
  loading: 'bg-ink-4',
  live: 'bg-ok',
  degraded: 'bg-gold-500',
  stale: 'bg-gold-500',
  error: 'bg-cinnabar-500',
};

const PHASE_TEXT: Record<RealtimeStatusPhase, string> = {
  loading: 'text-ink-3',
  live: 'text-ok',
  degraded: 'text-gold-500',
  stale: 'text-gold-500',
  error: 'text-cinnabar-500',
};

export interface RealtimeStatusPanelProps {
  data: RealtimeStatusResponse | null;
  updatedAt: number | null;
  now: number;
  isError?: boolean;
  isLoading?: boolean;
  /** 覆盖减少动效偏好（不传则读取系统/外观设置） */
  reducedMotion?: boolean;
}

interface TileProps {
  icon?: ReactNode;
  label: string;
  value: ReactNode;
  sub?: ReactNode;
  testId: string;
  valueClassName?: string;
  children?: ReactNode;
}

function Tile({ icon, label, value, sub, testId, valueClassName, children }: TileProps) {
  return (
    <div
      data-testid={testId}
      className="min-w-0 rounded-md border border-line-1 bg-bg-0/35 px-3 py-2.5"
    >
      <div className="flex items-center gap-1.5 text-[10.5px] uppercase tracking-[0.14em] text-ink-4">
        {icon}
        <span className="truncate">{label}</span>
      </div>
      <div className={cn('mt-1 break-words font-mono text-[19px] font-semibold leading-tight tabular-nums text-ink-1', valueClassName)}>
        {value}
      </div>
      {sub ? <div className="mt-1 text-[11px] leading-relaxed text-ink-3">{sub}</div> : null}
      {children}
    </div>
  );
}

/**
 * 可复用的实时状态面板主体（不含轮询与卡片外壳）。
 * - loading 且无快照：骨架条，不渲染任何数字；
 * - error 且无快照：错误提示 + 重试由外层按钮负责；
 * - 有快照（含陈旧/请求失败）：保留旧值并用金色/朱砂标注陈旧或连接中断；
 * - aria：隐藏的 role=status 仅播报 phase 标签（不随每秒新鲜度跳动刷屏）。
 */
export function RealtimeStatusPanel({
  data,
  updatedAt,
  now,
  isError = false,
  isLoading = false,
  reducedMotion,
}: RealtimeStatusPanelProps) {
  const prefersReduced = usePrefersReducedMotion();
  const reduce = reducedMotion ?? prefersReduced;
  const view = deriveRealtimeStatus({ data, updatedAt, now, isError, isLoading });
  const showPulse = !reduce && !view.stale && (view.phase === 'live' || view.phase === 'degraded');
  const c = data?.capture;
  const task = c?.active_task ?? null;
  const ws = data?.websocket;
  const t = data?.traffic;
  const th = data?.threats;
  const iface = task?.interface || c?.interface || '—';
  const captureReady = c?.ready === true && c?.status === 'ready';
  const captureValue = !data || !c ? '—' : captureReady ? '采集正常' : '采集降级';
  const wsValue = !ws ? '—' : ws.available === true ? '可用' : ws.available === false ? '不可用' : '—';
  const captureValueClass = !data || !c
    ? 'text-ink-3'
    : captureReady
      ? 'text-ok'
      : 'text-gold-500';
  const wsValueClass = !ws ? 'text-ink-3' : ws.available === true ? 'text-ok' : ws.available === false ? 'text-cinnabar-500' : 'text-ink-3';

  return (
    <div data-testid="realtime-status-panel" data-phase={view.phase} className="min-w-0 space-y-3">
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        className="sr-only"
        data-testid="realtime-status-announcer"
      >
        {`实时状态：${view.label}`}
      </div>

      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        <span
          data-testid="realtime-status-state"
          data-phase={view.phase}
          className={cn('inline-flex items-center gap-1.5 text-xs font-medium', PHASE_TEXT[view.phase])}
        >
          <span
            data-testid="realtime-status-dot"
            className={cn('inline-block h-2 w-2 rounded-full', PHASE_DOT[view.phase], showPulse && 'tj-rt-pulse')}
            aria-hidden
          />
          <span data-testid="realtime-status-label">{view.label}</span>
        </span>
        <span className="min-w-0 break-words text-[11.5px] text-ink-3" data-testid="realtime-status-desc">
          {view.detail}
        </span>
        <span
          data-testid="realtime-status-freshness"
          className={cn('ml-auto whitespace-nowrap text-[11.5px] tabular-nums', view.stale ? 'text-gold-500' : 'text-ink-4')}
        >
          {view.freshness.text}
        </span>
      </div>

      <div
        data-testid="realtime-status-reasons"
        className="flex flex-wrap items-center gap-1.5 text-[11px] leading-relaxed"
      >
        {view.phase === 'loading' ? (
          <span className="text-ink-4">正在获取实时状态与降级原因…</span>
        ) : view.reasons.length > 0 ? (
          view.reasons.map((reason) => {
            const guide = realtimeReasonGuide(reason.code);
            return (
              <span
                key={reason.code}
                data-testid="realtime-status-reason"
                data-code={reason.code}
                title={guide.advice || reason.label}
                className="inline-flex max-w-full items-center gap-1 rounded-sm border border-[color-mix(in_srgb,var(--tj-gold-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_8%,transparent)] px-1.5 py-0.5 text-gold-500"
              >
                <span className="break-words">{reason.label}</span>
                <span className="whitespace-nowrap font-mono text-[10px] opacity-65">{reason.code}</span>
              </span>
            );
          })
        ) : (
          <span className="text-ink-4" data-testid="realtime-status-no-reasons">
            {view.phase === 'live'
              ? '运行正常，无降级原因'
              : view.phase === 'error'
                ? '尚无状态快照，正在重连'
                : '后端未返回降级原因码'}
          </span>
        )}
      </div>

      {isLoading && !data ? (
        <div
          data-testid="realtime-status-skeleton"
          aria-hidden="true"
          className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4"
        >
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="rounded-md border border-line-1 bg-bg-0/35 px-3 py-2.5">
              <div className="h-2.5 w-16 rounded-sm bg-bg-2/70 animate-pulse" />
              <div className="mt-2.5 h-5 w-24 rounded-sm bg-bg-2/60 animate-pulse" />
              <div className="mt-2 h-2.5 w-32 max-w-full rounded-sm bg-bg-2/40 animate-pulse" />
            </div>
          ))}
        </div>
      ) : isError && !data ? (
        <div
          data-testid="realtime-status-unavailable"
          role="note"
          className="rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_38%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_8%,transparent)] px-3 py-3 text-[12px] text-ink-2"
        >
          实时状态接口暂时不可用，正在自动重试；未获取到快照前不展示任何数字。
        </div>
      ) : data ? (
        <div className="space-y-2.5">
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
            <Tile
              testId="realtime-tile-capture"
              icon={<Cpu size={12} aria-hidden />}
              label="采集状态"
              value={captureValue}
              valueClassName={captureValueClass}
              sub={
                <span className="space-y-0.5 block">
                  <span className="block break-words" data-testid="realtime-capture-task">
                    任务：{task ? `${task.name ?? '采集任务'} #${formatOptionalNumber(task.id)} · ${task.status ?? '—'}` : '—'}
                  </span>
                  <span className="block break-words" data-testid="realtime-capture-iface">
                    网卡：{iface} · {c?.receiving === true ? '接收中' : c?.receiving === false ? '未收包' : '收包状态 —'}
                  </span>
                  <span className="block break-words" data-testid="realtime-capture-packets">
                    近 60 秒 {formatOptionalNumber(c?.recent_packets)} 包 · 最近收包 {c?.last_packet_at ? formatTime(c.last_packet_at) : '—'}
                  </span>
                </span>
              }
            />
            <Tile
              testId="realtime-tile-ws"
              icon={<Wifi size={12} aria-hidden />}
              label="实时通道"
              value={wsValue}
              valueClassName={wsValueClass}
              sub={
                <span className="block">
                  连接数 {formatOptionalNumber(ws?.connections)} · WebSocket /ws
                </span>
              }
            />
            <Tile
              testId="realtime-tile-probes"
              icon={<Network size={12} aria-hidden />}
              label="探针在线 / 总数"
              value={<span data-testid="realtime-probes">{formatProbes(data.probes)}</span>}
              sub="分布式采集节点在线状态"
            />
            <Tile
              testId="realtime-tile-traffic"
              icon={<Gauge size={12} aria-hidden />}
              label="最近 60 秒流量"
              value={<span data-testid="realtime-traffic-bps">{formatBps(t?.bytes_per_second)}</span>}
              sub={
                <span className="space-y-0.5 block">
                  <span className="block" data-testid="realtime-traffic-flows">
                    流速率 {formatFlowsPerMinute(t)} · {formatOptionalNumber(t?.flows)} 流
                  </span>
                  <span className="block" data-testid="realtime-traffic-packets">
                    {formatPacketsBrief(t)}
                  </span>
                </span>
              }
            />
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
            <Tile
              testId="realtime-tile-alerts"
              icon={<BellRing size={12} aria-hidden />}
              label="新增告警（最近 60 秒）"
              value={<span data-testid="realtime-alerts-new">{formatOptionalNumber(th?.alerts_new)}</span>}
              sub={
                <span className="block" data-testid="realtime-alerts-breakdown">
                  严重 {formatOptionalNumber(th?.alerts_critical_new)} · 高危 {formatOptionalNumber(th?.alerts_high_new)} · 未处置严重{' '}
                  {formatOptionalNumber(th?.alerts_open_critical)}
                </span>
              }
            />
            <Tile
              testId="realtime-tile-incidents"
              icon={<ShieldAlert size={12} aria-hidden />}
              label="活跃事件"
              value={<span data-testid="realtime-incidents-active">{formatOptionalNumber(th?.incidents_active)}</span>}
              sub={
                <span className="block" data-testid="realtime-incidents-new">
                  最近 60 秒新增 {formatOptionalNumber(th?.incidents_new)} 起
                </span>
              }
            />
            <Tile
              testId="realtime-tile-latest"
              icon={<Clock size={12} aria-hidden />}
              label="最新告警时间"
              value={<span data-testid="realtime-latest-alert">{formatLatestAlertAt(data.latest_alert_at)}</span>}
              valueClassName="text-[17px]"
              sub={
                <span className="block" data-testid="realtime-snapshot-time">
                  快照生成 {data.generated_at ? formatTime(data.generated_at) : '—'} · 最近流 {data.latest_flow_at ? formatTime(data.latest_flow_at) : '—'}
                </span>
              }
            />
          </div>
        </div>
      ) : null}
    </div>
  );
}
