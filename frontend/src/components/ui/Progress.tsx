import { cn } from '@/lib/cn';

export type ProgressTone = 'cyan' | 'ok' | 'warn' | 'danger' | 'gold' | 'simulated';

const TONE_BG: Record<ProgressTone, string> = {
  cyan: 'bg-cyan-500',
  ok: 'bg-ok',
  warn: 'bg-warn',
  danger: 'bg-cinnabar-500',
  gold: 'bg-gold-500',
  simulated: 'bg-simulated',
};

export interface ProgressProps {
  value: number;
  max?: number;
  tone?: ProgressTone;
  size?: 'sm' | 'md';
  showLabel?: boolean;
  className?: string;
  label?: string;
}

export function Progress({ value, max = 100, tone = 'cyan', size = 'sm', showLabel = false, className, label }: ProgressProps) {
  const pct = Math.max(0, Math.min(100, max > 0 ? (value / max) * 100 : 0));
  return (
    <div className={cn('flex items-center gap-2', className)}>
      <div
        role="progressbar"
        aria-label={label}
        aria-valuemin={0}
        aria-valuemax={max}
        aria-valuenow={Math.round(Math.max(0, Math.min(max, value)))}
        className={cn('w-full overflow-hidden rounded-full bg-bg-4', size === 'sm' ? 'h-1' : 'h-1.5')}
      >
        <div
          className={cn('h-full rounded-full transition-[width] duration-300 ease-out', TONE_BG[tone])}
          style={{ width: `${pct}%` }}
        />
      </div>
      {showLabel ? <span className="tj-nums w-9 shrink-0 text-right font-mono text-caption text-ink-3">{Math.round(pct)}%</span> : null}
    </div>
  );
}
