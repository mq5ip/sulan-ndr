import type { ReactNode } from 'react';
import { ArrowDownRight, ArrowUpRight, Minus } from 'lucide-react';
import { cn } from '@/lib/cn';
import { Skeleton } from './Skeleton';
import { formatNumber } from '@/lib/format';

export type StatTone = 'cyan' | 'gold' | 'cinnabar' | 'ok' | 'warn' | 'simulated' | 'neutral';

const TONE_BAR: Record<StatTone, string> = {
  cyan: 'bg-cyan-500',
  gold: 'bg-gold-500',
  cinnabar: 'bg-cinnabar-500',
  ok: 'bg-ok',
  warn: 'bg-warn',
  simulated: 'bg-simulated',
  neutral: 'bg-line-2',
};

const TONE_TEXT: Record<StatTone, string> = {
  cyan: 'text-cyan-400',
  gold: 'text-gold-500',
  cinnabar: 'text-cinnabar-400',
  ok: 'text-ok',
  warn: 'text-warn',
  simulated: 'text-simulated',
  neutral: 'text-ink-2',
};

export interface StatProps {
  label: ReactNode;
  value: ReactNode;
  unit?: ReactNode;
  icon?: ReactNode;
  tone?: StatTone;
  hint?: ReactNode;
  delta?: { value: string; direction: 'up' | 'down' | 'flat'; good?: boolean };
  loading?: boolean;
  className?: string;
  /** 底部 2px 状态色条（大屏 KPI 用） */
  accent?: boolean;
  onClick?: () => void;
}

/** TjStat / TjKpiTile：标签 + 等宽 600 数字 + 底部 2px 状态条；禁止渐变文字 */
export function Stat({ label, value, unit, icon, tone = 'cyan', hint, delta, loading = false, className, accent = true, onClick }: StatProps) {
  const interactive = typeof onClick === 'function';
  return (
    <div
      className={cn(
        'relative overflow-hidden rounded-md border border-line-1 bg-bg-2 px-4 py-3.5 transition-colors',
        interactive && 'cursor-pointer hover:border-line-2 focus-visible:outline-none',
        className,
      )}
      onClick={onClick}
      role={interactive ? 'button' : undefined}
      tabIndex={interactive ? 0 : undefined}
      onKeyDown={
        interactive
          ? (e) => {
              if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                onClick?.();
              }
            }
          : undefined
      }
    >
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-small text-ink-3">{label}</span>
        {icon ? <span className={cn('inline-flex shrink-0 items-center', TONE_TEXT[tone])}>{icon}</span> : null}
      </div>
      {loading ? (
        <Skeleton className="mt-2.5 h-7 w-24" />
      ) : (
        <div className="mt-1.5 flex items-baseline gap-1.5">
          <span className="tj-nums truncate font-mono text-kpi font-semibold text-ink-1">
            {typeof value === 'number' ? formatNumber(value) : value}
          </span>
          {unit ? <span className="shrink-0 text-small text-ink-3">{unit}</span> : null}
        </div>
      )}
      <div className="mt-1 flex min-h-[18px] items-center gap-2 text-small">
        {delta ? (
          <span
            className={cn(
              'tj-nums inline-flex items-center gap-0.5 font-mono',
              delta.direction === 'flat' ? 'text-ink-3' : delta.good === false ? 'text-cinnabar-400' : delta.good === true ? 'text-ok' : 'text-ink-2',
            )}
          >
            {delta.direction === 'up' ? <ArrowUpRight size={12} aria-hidden /> : delta.direction === 'down' ? <ArrowDownRight size={12} aria-hidden /> : <Minus size={12} aria-hidden />}
            {delta.value}
          </span>
        ) : null}
        {hint ? <span className="truncate text-ink-3">{hint}</span> : null}
      </div>
      {accent ? <span className={cn('absolute inset-x-0 bottom-0 h-[2px]', TONE_BAR[tone])} aria-hidden /> : null}
    </div>
  );
}

export const KpiTile = Stat;
