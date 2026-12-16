import type { ReactNode } from 'react';
import { Clock, RefreshCw } from 'lucide-react';
import { cn } from '@/lib/cn';
import { Button } from '../ui/Button';
import { DateRangePicker, type TimeRangeValue } from '../ui/DateRangePicker';

export function localTimezoneLabel(date: Date = new Date()): string {
  const offsetMin = -date.getTimezoneOffset();
  const sign = offsetMin >= 0 ? '+' : '-';
  const abs = Math.abs(offsetMin);
  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
  const mm = String(abs % 60).padStart(2, '0');
  const tz = (() => {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone;
    } catch {
      return '';
    }
  })();
  return tz ? `${tz} · UTC${sign}${hh}:${mm}` : `UTC${sign}${hh}:${mm}`;
}

export interface TimeRangeBarProps {
  start: string;
  end: string;
  onChange: (next: TimeRangeValue) => void;
  onRefresh?: () => void;
  loading?: boolean;
  /** 时间窗说明（如 "统计窗口最多 90 天"） */
  hint?: ReactNode;
  extra?: ReactNode;
  className?: string;
}

/** TimeRangeBar：时间窗快捷项 + 自定义 + 时区提示 */
export function TimeRangeBar({ start, end, onChange, onRefresh, loading = false, hint, extra, className }: TimeRangeBarProps) {
  return (
    <div
      className={cn(
        'flex flex-wrap items-center gap-x-3 gap-y-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2.5',
        className,
      )}
    >
      <span className="inline-flex shrink-0 items-center gap-1.5 text-small text-ink-3">
        <Clock size={13} aria-hidden />
        时间范围
      </span>
      <div className="min-w-0 flex-1">
        <DateRangePicker start={start} end={end} onChange={onChange} disabled={loading} />
      </div>
      {extra}
      {onRefresh ? (
        <Button
          variant="ghost"
          size="sm"
          icon={<RefreshCw size={13} className={cn(loading && 'animate-spin')} aria-hidden />}
          onClick={onRefresh}
          disabled={loading}
        >
          刷新
        </Button>
      ) : null}
      <span className="w-full text-caption text-ink-4 lg:w-auto" title="时间以本地时区显示，接口传输为 UTC ISO-8601">
        时间按本地时区显示 · {localTimezoneLabel()}
        {hint ? <span className="ml-2 text-ink-3">{hint}</span> : null}
      </span>
    </div>
  );
}
