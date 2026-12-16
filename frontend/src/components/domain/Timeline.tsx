import type { CSSProperties, ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/format';
import { asArray } from '@/lib/arrays';
import { EmptyState } from '../ui/EmptyState';

export type TimelineTone = 'default' | 'cyan' | 'warn' | 'danger' | 'ok' | 'simulated' | 'gold';

const TONE_VAR: Record<TimelineTone, string> = {
  default: '--tj-text-3',
  cyan: '--tj-cyan-500',
  warn: '--tj-warn',
  danger: '--tj-danger',
  ok: '--tj-ok',
  simulated: '--tj-simulated',
  gold: '--tj-gold-500',
};

export interface TimelineItem {
  id: string | number;
  /** ISO 时间（UTC），显示为本地时区 */
  time: string;
  title: ReactNode;
  description?: ReactNode;
  tone?: TimelineTone;
  icon?: ReactNode;
  /** 操作者/来源（如 "admin"、"系统"） */
  actor?: ReactNode;
  /** 标题右侧附加标签 */
  tags?: ReactNode;
  onClick?: () => void;
}

export interface TimelineProps {
  items?: TimelineItem[] | null;
  className?: string;
  emptyTitle?: string;
  emptyDescription?: string;
}

/** Timeline：事件时间线（证据链/审计/事件演进） */
export function Timeline({ items, className, emptyTitle = '暂无时间线记录', emptyDescription }: TimelineProps) {
  const safeItems = asArray<TimelineItem>(items).filter((item): item is TimelineItem => Boolean(item));
  if (safeItems.length === 0) {
    return <EmptyState title={emptyTitle} description={emptyDescription} compact />;
  }
  return (
    <ol className={cn('relative flex flex-col', className)}>
      {safeItems.map((item, idx) => {
        const tone = item.tone ?? 'default';
        const style = { '--tl': `var(${TONE_VAR[tone]})` } as CSSProperties;
        const interactive = Boolean(item.onClick);
        return (
          <li
            key={item.id}
            style={style}
            className="grid grid-cols-[92px_18px_minmax(0,1fr)] gap-x-2.5 pb-3 last:pb-0 sm:grid-cols-[116px_18px_minmax(0,1fr)]"
          >
            <div className="pt-[7px] text-right text-caption text-ink-3">
              <span className="tj-nums font-mono" title={item.time}>
                {formatDateTime(item.time)}
              </span>
            </div>
            <div className="relative flex justify-center">
              {idx < safeItems.length - 1 ? (
                <span className="absolute bottom-[-12px] top-5 w-px bg-line-2" aria-hidden />
              ) : null}
              <span className="relative z-10 mt-1.5 flex h-3.5 w-3.5 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tl)_55%,transparent)] bg-bg-2">
                {item.icon ?? <span className="h-1.5 w-1.5 rounded-full bg-[color:var(--tl)]" aria-hidden />}
              </span>
            </div>
            <div
              role={interactive ? 'button' : undefined}
              tabIndex={interactive ? 0 : undefined}
              onClick={item.onClick}
              onKeyDown={
                interactive
                  ? (e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        item.onClick?.();
                      }
                    }
                  : undefined
              }
              className={cn(
                'min-w-0 rounded-md border border-line-1 bg-bg-2 px-3 py-2',
                interactive && 'cursor-pointer transition-colors hover:border-line-2 focus-visible:outline-none',
              )}
            >
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                <span className="min-w-0 text-body font-medium text-ink-1">{item.title}</span>
                {item.actor ? <span className="text-caption text-ink-3">{item.actor}</span> : null}
                {item.tags}
              </div>
              {item.description ? <div className="mt-1 break-words text-small text-ink-2">{item.description}</div> : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
