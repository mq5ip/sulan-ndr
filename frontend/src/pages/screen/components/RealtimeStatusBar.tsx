// T61：大屏底栏始终可见的「实时状态」条（GET /dashboards/realtime-status，每 3s 轮询，失败退避）。
// 不随页面时间窗切换消失；承载 live/degraded/stale/error/loading 语义，不伪造实时。
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, ChevronUp, RefreshCw } from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import { usePrefersReducedMotion } from '@/pages/screen/hooks';
import {
  buildRealtimeBrief,
  buildRealtimeDetailRows,
  deriveRealtimeStatus,
  isDocumentHidden,
  normalizeRefreshMs,
  realtimeBackoffMs,
  realtimeReasonGuide,
  type RealtimeStatusPhase,
  type RealtimeReason,
  type RealtimeStatusView,
} from '@/pages/screen/realtime';
import type { RealtimeStatusResponse } from '@/types/screen';
import { cn } from '@/lib/cn';
import { asArray } from '@/lib/arrays';

export const REALTIME_STATUS_QUERY_KEY = ['screen', 'realtime-status'] as const;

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
  error: 'text-cinnabar-400',
};

const PHASE_BORDER: Record<RealtimeStatusPhase, string> = {
  loading: 'border-line-1',
  live: 'border-[color-mix(in_srgb,var(--tj-ok)_38%,transparent)] bg-[color-mix(in_srgb,var(--tj-ok)_8%,transparent)]',
  degraded: 'border-[color-mix(in_srgb,var(--tj-gold-500)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_8%,transparent)]',
  stale: 'border-[color-mix(in_srgb,var(--tj-gold-500)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_8%,transparent)]',
  error: 'border-[color-mix(in_srgb,var(--tj-cinnabar-500)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_8%,transparent)]',
};

export interface RealtimeStatusBarViewProps {
  data: RealtimeStatusResponse | null;
  updatedAt: number | null;
  now: number;
  isError?: boolean;
  isLoading?: boolean;
  isFetching?: boolean;
  /** 是否默认展开详情（用于测试） */
  defaultOpen?: boolean;
  /** 覆盖减少动效偏好（不传则读取系统/外观设置） */
  reducedMotion?: boolean;
}

export function RealtimeStatusBarView({
  data,
  updatedAt,
  now,
  isError = false,
  isLoading = false,
  isFetching = false,
  defaultOpen = false,
  reducedMotion,
}: RealtimeStatusBarViewProps) {
  const prefersReduced = usePrefersReducedMotion();
  const reduce = reducedMotion ?? prefersReduced;
  const [open, setOpen] = useState(defaultOpen);
  const panelId = useId();
  const rootRef = useRef<HTMLDivElement>(null);
  const view: RealtimeStatusView = deriveRealtimeStatus({ data, updatedAt, now, isError, isLoading });
  const brief = buildRealtimeBrief(data);
  const rows = buildRealtimeDetailRows(data);
  const reasons = asArray<RealtimeReason>(view.reasons);
  const showPulse = !reduce && (view.phase === 'live' || view.phase === 'degraded');

  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onDown = (e: MouseEvent) => {
      if (rootRef.current && e.target instanceof Node && !rootRef.current.contains(e.target)) setOpen(false);
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('mousedown', onDown);
    return () => {
      document.removeEventListener('keydown', onKey);
      document.removeEventListener('mousedown', onDown);
    };
  }, [open]);

  const freshText = view.freshness.updatedAt ? view.freshness.text : '';
  const summaryAria =
    '实时状态：' + view.label + '。' + view.detail + '。' + freshText + '。' + (open ? '按回车收起详情' : '按回车查看详情');

  const loading = view.phase === 'loading';
  const stale = view.stale;

  return (
    <div ref={rootRef} className="tj-rt-status relative min-w-0 shrink-0" data-testid="screen-realtime-status">
      <button
        type="button"
        data-testid="screen-realtime-toggle"
        data-phase={view.phase}
        aria-expanded={open}
        aria-controls={panelId}
        aria-label={summaryAria}
        title={view.label + ' · ' + view.detail}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          'tj-rt-toggle flex h-7 min-w-0 max-w-[780px] items-center gap-2 overflow-hidden rounded-sm border px-2 font-mono text-[11px] leading-none tracking-[0.02em] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-400',
          PHASE_BORDER[view.phase],
        )}
      >
        <span className="flex shrink-0 items-center gap-1.5" data-testid="screen-realtime-label">
          <span
            className={cn('h-1.5 w-1.5 rounded-full', PHASE_DOT[view.phase], showPulse && 'tj-rt-pulse')}
            data-testid="screen-realtime-dot"
            aria-hidden
          />
          <span className={cn('font-semibold', PHASE_TEXT[view.phase])}>{view.label}</span>
        </span>
        {loading ? (
          <span className="flex items-center gap-2 text-ink-3" data-testid="screen-realtime-skeleton" aria-hidden>
            <span className="h-2.5 w-14 animate-pulse rounded-sm bg-bg-4" />
            <span className="h-2.5 w-20 animate-pulse rounded-sm bg-bg-4" />
            <span className="h-2.5 w-12 animate-pulse rounded-sm bg-bg-4" />
          </span>
        ) : (
          <span className="tj-nums flex min-w-0 items-center gap-1.5 overflow-hidden text-ink-2" data-testid="screen-realtime-brief">
            {view.phase === 'error' ? (
              <span className="text-cinnabar-400">实时状态接口不可用，正在重试</span>
            ) : (
              <>
                <span className="truncate" data-testid="rt-brief-capture">{brief.capture}</span>
                <Sep />
                <span className="tj-rt-field-ws shrink-0" data-testid="rt-brief-ws">WS {brief.ws}</span>
                <Sep />
                <span className="tj-rt-field-probes shrink-0" data-testid="rt-brief-probes">探针 {brief.probes}</span>
                <Sep />
                <span className="tj-rt-field-traffic shrink-0" data-testid="rt-brief-traffic">60s {brief.traffic}</span>
                <Sep />
                <span className="tj-rt-field-alerts shrink-0" data-testid="rt-brief-alerts">
                  {'告警+' + brief.alertsNew + '/严重' + brief.alertsCritical + '/事件' + brief.incidentsActive}
                </span>
                <span className="tj-rt-field-latest inline-flex shrink-0 items-center gap-1.5">
                  <Sep />
                  <span className="shrink-0" data-testid="rt-brief-latest">最新告警 {brief.latestAlert}</span>
                </span>
                {view.updatedAt !== null ? (
                  <span className="tj-rt-field-updated inline-flex shrink-0 items-center gap-1.5">
                    <Sep />
                    <span className={cn('shrink-0', stale ? 'text-gold-500' : 'text-ink-4')} data-testid="rt-brief-updated">
                      更新 {formatScreenClock(view.updatedAt)} · {view.freshness.ageSeconds ?? 0} 秒前
                    </span>
                  </span>
                ) : null}
              </>
            )}
          </span>
        )}
        {isFetching && !loading ? (
          <RefreshCw size={11} className={cn('shrink-0 text-ink-4', !reduce && 'animate-spin')} aria-hidden />
        ) : null}
        <ChevronUp
          size={12}
          className={cn('shrink-0 text-ink-4 transition-transform', open ? 'rotate-180' : 'rotate-0')}
          aria-hidden
        />
      </button>

      {open ? (
        <div
          id={panelId}
          role="dialog"
          aria-label="实时状态详情"
          data-testid="screen-realtime-detail"
          className="absolute bottom-[calc(100%+10px)] right-0 z-40 w-[min(560px,calc(100vw-24px))] max-w-[calc(100vw-24px)] rounded-md border border-line-2 bg-bg-1/95 p-4 text-screen-small shadow-[0_18px_50px_color-mix(in_srgb,var(--tj-bg-0)_70%,transparent)] backdrop-blur-md"
        >
          <div className="flex items-center justify-between gap-3 border-b border-line-1 pb-2.5">
            <div className="flex items-center gap-2">
              <Activity size={14} className={PHASE_TEXT[view.phase]} aria-hidden />
              <span className="font-display text-[16px] font-semibold tracking-[0.06em] text-ink-1">实时状态</span>
              <span className={cn('font-mono text-[11px]', PHASE_TEXT[view.phase])} data-testid="rt-detail-label">
                {view.label}
              </span>
            </div>
            <span className="text-caption text-ink-4" data-testid="rt-detail-freshness">
              {view.freshness.label}
            </span>
          </div>
          <p className="mt-2.5 text-small leading-relaxed text-ink-3" data-testid="rt-detail-desc">
            {view.detail}
          </p>
          {reasons.length > 0 ? (
            <ul
              className="mt-2.5 flex flex-col gap-1.5 rounded-sm border border-[color-mix(in_srgb,var(--tj-gold-500)_32%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_7%,transparent)] p-2.5"
              data-testid="rt-detail-reasons"
            >
              {reasons.map((r) => {
                const guide = realtimeReasonGuide(r.code);
                return (
                  <li key={r.code} className="flex items-start gap-2">
                    <span className="mt-0.5 shrink-0 rounded-sm border border-line-2 px-1 font-mono text-[10px] text-gold-500">{r.code}</span>
                    <span className="min-w-0 text-ink-2">
                      <span className="font-medium">{guide.label}</span>
                      {guide.advice ? <span className="text-ink-4"> — {guide.advice}</span> : null}
                    </span>
                  </li>
                );
              })}
            </ul>
          ) : null}
          <dl className="mt-3 grid grid-cols-2 gap-x-5 gap-y-2.5" data-testid="rt-detail-rows">
            {rows.map((row) => (
              <div key={row.key} className="min-w-0" data-testid={'rt-detail-' + row.key}>
                <dt className="text-caption text-ink-4">{row.label}</dt>
                <dd className="mt-0.5 truncate font-mono text-small text-ink-1" title={row.value}>{row.value}</dd>
              </div>
            ))}
          </dl>
          <div className="mt-3 flex items-center justify-between border-t border-line-1 pt-2 text-caption text-ink-4">
            <span>每 3 秒轮询 · 超过 10 秒未更新标为陈旧 · Esc 关闭</span>
            <span className="font-mono">GET /api/v1/dashboards/realtime-status</span>
          </div>
        </div>
      ) : null}
    </div>
  );
}

function Sep() {
  return <span className="shrink-0 text-ink-4" aria-hidden>·</span>;
}

function formatScreenClock(ts: number): string {
  const d = new Date(ts);
  const pad = (n: number) => String(n).padStart(2, '0');
  return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

export interface RealtimeStatusQueryState {
  data: RealtimeStatusResponse | null;
  updatedAt: number | null;
  now: number;
  isError: boolean;
  isLoading: boolean;
  isFetching: boolean;
  refetch: () => void;
}

/**
 * 共用查询：GET /dashboards/realtime-status，每 3s 轮询（refresh_after_ms 保护）、页面隐藏暂停、
 * 失败指数退避并保留上次快照。态势大屏底栏与控制台总览实时状态区共用同一 queryKey。
 */
export function useRealtimeStatusQuery(): RealtimeStatusQueryState {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const query = useQuery({
    queryKey: REALTIME_STATUS_QUERY_KEY,
    queryFn: ({ signal }) => dashboardsApi.realtimeStatus(signal),
    staleTime: 0,
    retry: 1,
    retryDelay: 500,
    refetchOnWindowFocus: true,
    refetchInterval: (q) => {
      const base = normalizeRefreshMs(q.state.data?.refresh_after_ms);
      if (isDocumentHidden()) return false;
      if (q.state.status === 'error') return realtimeBackoffMs(base, q.state.errorUpdateCount);
      return base;
    },
  });

  const onRefresh = useCallback(() => {
    void query.refetch();
  }, [query]);

  return {
    data: query.data ?? null,
    updatedAt: query.data ? query.dataUpdatedAt || null : null,
    now,
    isError: query.isError,
    isLoading: query.isLoading,
    isFetching: query.isFetching,
    refetch: onRefresh,
  };
}

/** 连接版：轮询 GET /dashboards/realtime-status；页面隐藏暂停、失败指数退避、保留上次快照。 */
export function ScreenRealtimeStatusBar() {
  const { data, updatedAt, now, isError, isLoading, isFetching, refetch } = useRealtimeStatusQuery();

  return (
    <div className="tj-screen-realtime-wrap flex min-w-0 items-center gap-1.5">
      <RealtimeStatusBarView
        data={data}
        updatedAt={updatedAt}
        now={now}
        isError={isError}
        isLoading={isLoading}
        isFetching={isFetching && !isLoading}
      />
      <button
        type="button"
        onClick={refetch}
        aria-label="立即刷新实时状态"
        title="立即刷新实时状态"
        className="flex h-7 w-7 shrink-0 items-center justify-center rounded-sm border border-line-1 text-ink-4 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
      >
        <RefreshCw size={11} className={cn(isFetching && 'animate-spin')} aria-hidden />
      </button>
    </div>
  );
}

export default ScreenRealtimeStatusBar;
