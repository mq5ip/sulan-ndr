import { useMemo } from 'react';
import { CalendarRange } from 'lucide-react';
import { cn } from '@/lib/cn';
import { QUICK_RANGES, quickRangeToIso, type QuickRangeKey } from '@/lib/format';
import { Tooltip } from './Tooltip';

export interface TimeRangeValue {
  start: string;
  end: string;
}

export interface DateRangePickerProps {
  start: string;
  end: string;
  onChange: (next: TimeRangeValue) => void;
  disabled?: boolean;
  className?: string;
  /** 隐藏自定义时间输入，仅保留快捷 chips */
  quickOnly?: boolean;
}

const MAX_RANGE_MS = 90 * 24 * 3_600_000;
const QUICK_TOLERANCE_MS = 5 * 60_000;

const SHORT_LABEL: Record<QuickRangeKey, string> = {
  '1h': '1h',
  '6h': '6h',
  '24h': '24h',
  '7d': '7d',
  '30d': '30d',
  '90d': '90d',
};

function pad(n: number): string {
  return String(n).padStart(2, '0');
}

/** ISO → datetime-local 的本地值（YYYY-MM-DDTHH:mm） */
function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '';
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function fromLocalInput(value: string): string | null {
  if (!value) return null;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

function inferQuick(start: string, end: string): QuickRangeKey | null {
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (!Number.isFinite(s) || !Number.isFinite(e)) return null;
  if (Math.abs(Date.now() - e) > QUICK_TOLERANCE_MS) return null;
  const diff = e - s;
  for (const r of QUICK_RANGES) {
    if (Math.abs(diff - r.hours * 3_600_000) <= QUICK_TOLERANCE_MS) return r.key;
  }
  return null;
}

/**
 * TjDateRangePicker：快捷范围（1h/6h/24h/7d/30d/90d）+ 自定义起止时间；
 * 输出 UTC ISO-8601 Z。最长 90 天，开始须早于结束。
 */
export function DateRangePicker({ start, end, onChange, disabled = false, className, quickOnly = false }: DateRangePickerProps) {
  const activeQuick = useMemo(() => inferQuick(start, end), [start, end]);
  const s = Date.parse(start);
  const e = Date.parse(end);
  const invalidOrder = Number.isFinite(s) && Number.isFinite(e) && s >= e;
  const tooLong = Number.isFinite(s) && Number.isFinite(e) && s < e && e - s > MAX_RANGE_MS;

  const pickQuick = (key: QuickRangeKey) => {
    if (disabled) return;
    onChange(quickRangeToIso(key));
  };

  return (
    <div className={cn('flex flex-col gap-1.5', className)}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 text-small text-ink-3">
          <CalendarRange size={13} aria-hidden />
          时间范围
        </span>
        <div className="flex flex-wrap items-center gap-1" role="group" aria-label="快捷时间范围">
          {QUICK_RANGES.map((r) => {
            const active = activeQuick === r.key;
            return (
              <Tooltip key={r.key} content={r.label}>
                <button
                  type="button"
                  aria-pressed={active}
                  disabled={disabled}
                  onClick={() => pickQuick(r.key)}
                  className={cn(
                    'tj-nums h-7 rounded-md border px-2 font-mono text-small transition-colors focus-visible:outline-none disabled:cursor-not-allowed disabled:cursor-not-allowed disabled:text-ink-3',
                    active
                      ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] bg-cyan-soft text-cyan-400'
                      : 'border-line-1 bg-bg-3 text-ink-3 hover:border-line-2 hover:text-ink-1',
                  )}
                >
                  {SHORT_LABEL[r.key]}
                </button>
              </Tooltip>
            );
          })}
        </div>
        {!quickOnly ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              type="datetime-local"
              aria-label="开始时间"
              disabled={disabled}
              value={toLocalInput(start)}
              aria-invalid={invalidOrder || tooLong || undefined}
              onChange={(ev) => {
                const iso = fromLocalInput(ev.target.value);
                if (iso) onChange({ start: iso, end });
              }}
              className="h-7 rounded-md border border-line-2 bg-bg-3 px-2 font-mono text-small text-ink-1 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] focus:shadow-focus focus:outline-none disabled:cursor-not-allowed disabled:text-ink-3"
            />
            <span className="text-small text-ink-4">至</span>
            <input
              type="datetime-local"
              aria-label="结束时间"
              disabled={disabled}
              value={toLocalInput(end)}
              aria-invalid={invalidOrder || tooLong || undefined}
              onChange={(ev) => {
                const iso = fromLocalInput(ev.target.value);
                if (iso) onChange({ start, end: iso });
              }}
              className="h-7 rounded-md border border-line-2 bg-bg-3 px-2 font-mono text-small text-ink-1 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_70%,transparent)] focus:shadow-focus focus:outline-none disabled:cursor-not-allowed disabled:text-ink-3"
            />
          </div>
        ) : null}
      </div>
      {invalidOrder ? (
        <p role="alert" className="text-small text-cinnabar-400">
          开始时间需早于结束时间
        </p>
      ) : tooLong ? (
        <p role="alert" className="text-small text-cinnabar-400">
          时间跨度不能超过 90 天
        </p>
      ) : null}
    </div>
  );
}
