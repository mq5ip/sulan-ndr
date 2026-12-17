import type { CSSProperties } from 'react';
import type { Severity } from '@/types/api';
import { cn } from '@/lib/cn';

export const SEVERITY_ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: '严重',
  high: '高',
  medium: '中',
  low: '低',
  info: '信息',
};

export const SEVERITY_VAR: Record<Severity, string> = {
  critical: '--tj-sev-critical',
  high: '--tj-sev-high',
  medium: '--tj-sev-medium',
  low: '--tj-sev-low',
  info: '--tj-sev-info',
};

/** 与主题联动的严重级颜色引用（SVG/HTML/CSS 可直接使用；canvas 由 EChart 解析） */
export const SEVERITY_HEX: Record<Severity, string> = {
  critical: 'var(--tj-sev-critical)',
  high: 'var(--tj-sev-high)',
  medium: 'var(--tj-sev-medium)',
  low: 'var(--tj-sev-low)',
  info: 'var(--tj-sev-info)',
};

/** 入参声明为 unknown：接口字段可能是数字/对象/数组，不能假设是字符串（否则 .toLowerCase 抛错让整页进错误边界）。 */
export function normalizeSeverity(value: unknown): Severity {
  const v = typeof value === 'string' ? value.toLowerCase() : '';
  return (SEVERITY_ORDER as string[]).includes(v) ? (v as Severity) : 'info';
}

export function severityLabel(value: unknown): string {
  if (typeof value !== 'string' || !value) return '信息';
  const v = value.toLowerCase();
  return (SEVERITY_LABEL as Record<string, string>)[v] ?? value;
}

/** 严重级序数：critical=5 … info=1（用于排序/比较） */
export function severityRank(value: unknown): number {
  const idx = SEVERITY_ORDER.indexOf(normalizeSeverity(value));
  return idx < 0 ? 0 : SEVERITY_ORDER.length - idx;
}

export interface SeverityBadgeProps {
  severity: string | null | undefined;
  /** sm=h-5（默认，表格内） / md=h-6（详情） / lg=h-7（大屏） */
  size?: 'sm' | 'md' | 'lg';
  withDot?: boolean;
  className?: string;
  /** 覆盖文案（默认中文：严重/高/中/低/信息） */
  label?: string;
}

const SIZE: Record<'sm' | 'md' | 'lg', string> = {
  sm: 'h-5 px-1.5 text-caption gap-1',
  md: 'h-6 px-2 text-small gap-1.5',
  lg: 'h-7 px-2.5 text-body gap-1.5',
};

/** SeverityBadge：色点 + 中文文案（DESIGN_SYSTEM §2.4，固定映射） */
export function SeverityBadge({ severity, size = 'sm', withDot = true, className, label }: SeverityBadgeProps) {
  const sev = normalizeSeverity(severity);
  const text = label ?? SEVERITY_LABEL[sev];
  return (
    <span
      title={`严重级：${text}（${typeof severity === 'string' && severity ? severity : 'info'}）`}
      style={{ '--sev': `var(${SEVERITY_VAR[sev]})` } as CSSProperties}
      className={cn(
        'inline-flex shrink-0 items-center whitespace-nowrap rounded-sm border font-medium',
        'border-[color-mix(in_srgb,var(--sev)_34%,transparent)] bg-[color-mix(in_srgb,var(--sev)_14%,transparent)] text-[color:var(--sev)]',
        SIZE[size],
        className,
      )}
    >
      {withDot ? <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[color:var(--sev)]" aria-hidden /> : null}
      {text}
    </span>
  );
}
