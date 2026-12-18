import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

export type TagTone =
  | 'neutral'
  | 'cyan'
  | 'gold'
  | 'cinnabar'
  | 'ok'
  | 'warn'
  | 'blue'
  | 'purple'
  | 'orange'
  | 'outline';

const TONES: Record<TagTone, string> = {
  neutral: 'border-line-1 bg-bg-3 text-ink-2',
  cyan: 'border-[color-mix(in_srgb,var(--tj-cyan-500)_30%,transparent)] bg-cyan-soft text-cyan-400',
  gold: 'border-[color-mix(in_srgb,var(--tj-gold-500)_30%,transparent)] bg-gold-soft text-gold-500',
  cinnabar: 'border-[color-mix(in_srgb,var(--tj-cinnabar-500)_35%,transparent)] bg-cinnabar-soft text-cinnabar-400',
  ok: 'border-[color-mix(in_srgb,var(--tj-ok)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-ok)_14%,transparent)] text-ok',
  warn: 'border-[color-mix(in_srgb,var(--tj-gold-500)_35%,transparent)] bg-gold-soft text-warn',
  blue: 'border-[color-mix(in_srgb,var(--tj-sev-low)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-sev-low)_16%,transparent)] text-sev-low',
  purple: 'border-[color-mix(in_srgb,var(--tj-simulated)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-simulated)_16%,transparent)] text-simulated',
  orange: 'border-[color-mix(in_srgb,var(--tj-sev-high)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-sev-high)_16%,transparent)] text-sev-high',
  outline: 'border-line-2 bg-transparent text-ink-3',
};

export interface TagProps {
  tone?: TagTone;
  children: ReactNode;
  className?: string;
  title?: string;
  icon?: ReactNode;
}

/** TjTag：小号状态标签（h-5，11px） */
export function Tag({ tone = 'neutral', children, className, title, icon }: TagProps) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex h-5 max-w-full items-center gap-1 whitespace-nowrap rounded-sm border px-1.5 text-caption font-medium',
        TONES[tone],
        className,
      )}
    >
      {icon ? <span className="inline-flex shrink-0 items-center">{icon}</span> : null}
      {children}
    </span>
  );
}

export type BadgeTone = 'cinnabar' | 'cyan' | 'gold' | 'neutral' | 'ok';

const BADGE_TONES: Record<BadgeTone, string> = {
  cinnabar: 'bg-cinnabar-500 text-on-accent',
  cyan: 'bg-cyan-500 text-on-accent',
  gold: 'bg-gold-500 text-on-gold',
  neutral: 'bg-bg-4 text-ink-2',
  ok: 'bg-ok text-on-ok',
};

export interface BadgeProps {
  count?: number;
  max?: number;
  tone?: BadgeTone;
  children?: ReactNode;
  className?: string;
  /** 仅显示小圆点（不显示数字） */
  dot?: boolean;
}

/** TjBadge：计数徽标；count<=0 且未提供 children 时不渲染 */
export function Badge({ count = 0, max = 99, tone = 'cinnabar', children, className, dot = false }: BadgeProps) {
  const hasNum = count > 0;
  if (!hasNum && children === undefined && !dot) return null;
  if (dot) {
    return (
      <span
        className={cn('inline-block h-1.5 w-1.5 shrink-0 rounded-full', tone === 'cinnabar' ? 'bg-cinnabar-500' : tone === 'gold' ? 'bg-gold-500' : tone === 'ok' ? 'bg-ok' : 'bg-cyan-500', className)}
        aria-hidden
      />
    );
  }
  return (
    <span
      className={cn(
        'tj-nums inline-flex h-[18px] min-w-[18px] shrink-0 items-center justify-center rounded-full px-1 text-caption font-semibold leading-none',
        BADGE_TONES[tone],
        className,
      )}
    >
      {children ?? (count > max ? `${max}+` : count)}
    </span>
  );
}

/** 固定语义标识（DESIGN_SYSTEM §4）：模拟 / 本地降级 / 待审批 */
export function SimBadge({ className }: { className?: string }) {
  return (
    <Tag tone="purple" title="该结果来自沙箱模拟/静态分析，未执行真实样本" className={className}>
      模拟
    </Tag>
  );
}

export function FallbackBadge({ className }: { className?: string }) {
  return (
    <Tag tone="outline" title="AI 服务不可用，当前为本地规则降级结果" className={cn('border-[color-mix(in_srgb,var(--tj-simulated)_50%,transparent)] text-simulated', className)}>
      本地降级
    </Tag>
  );
}

export function PendingBadge({ className }: { className?: string }) {
  return (
    <Tag tone="gold" className={className}>
      待审批
    </Tag>
  );
}
