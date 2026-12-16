import type { CSSProperties } from 'react';
import { cn } from '@/lib/cn';
import type { Severity } from '@/types/api';
import { normalizeSeverity, severityLabel, SEVERITY_VAR } from './SeverityBadge';

export function riskToSeverity(score: number | null | undefined): Severity {
  if (score === null || score === undefined || Number.isNaN(score)) return 'info';
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  if (score >= 10) return 'low';
  return 'info';
}

export interface RiskScoreProps {
  score: number | null | undefined;
  size?: 'sm' | 'md';
  /** 是否在数字后附严重级文案 */
  showLabel?: boolean;
  className?: string;
}

/** RiskScore：0–100 小横条 + 等宽数字，色阶取严重级 */
export function RiskScore({ score, size = 'sm', showLabel = false, className }: RiskScoreProps) {
  const valid = typeof score === 'number' && Number.isFinite(score);
  const clamped = valid ? Math.max(0, Math.min(100, Math.round(score))) : 0;
  const sev = riskToSeverity(valid ? score : null);
  const v = normalizeSeverity(sev);
  if (!valid) {
    return <span className={cn('tj-nums font-mono text-ink-4', size === 'sm' ? 'text-small' : 'text-body', className)}>—</span>;
  }
  return (
    <span
      title={`风险评分 ${clamped}/100（${severityLabel(v)}）`}
      style={{ '--sev': `var(${SEVERITY_VAR[v]})` } as CSSProperties}
      className={cn('inline-flex items-center gap-2', className)}
    >
      <span
        className={cn('relative inline-block shrink-0 overflow-hidden rounded-full bg-bg-4', size === 'sm' ? 'h-1 w-14' : 'h-1.5 w-20')}
        role="meter"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={clamped}
        aria-label="风险评分"
      >
        <span
          className="absolute inset-y-0 left-0 rounded-full bg-[color:var(--sev)]"
          style={{ width: `${clamped}%` }}
        />
      </span>
      <span className={cn('tj-nums font-mono font-semibold text-[color:var(--sev)]', size === 'sm' ? 'text-small' : 'text-body')}>
        {clamped}
      </span>
      {showLabel ? <span className="text-caption text-ink-3">{severityLabel(v)}</span> : null}
    </span>
  );
}
