import type { CSSProperties, ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { cn } from '@/lib/cn';
import { asArray } from '@/lib/arrays';
import { formatNumber } from '@/lib/format';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';

export interface TopBarItem {
  /** 唯一键（默认用 label 字符串） */
  key?: string;
  label: ReactNode;
  /** 悬停全称（label 被截断时） */
  title?: string;
  value: number;
  /** 数值右侧的附加说明（百分比、变化等） */
  sub?: ReactNode;
  /** 点击跳转 */
  to?: string;
  onClick?: () => void;
  /** 覆盖条形颜色（CSS 颜色/var） */
  color?: string;
}

export interface TopBarListProps {
  items: TopBarItem[];
  /** 最大展示条数（默认 8） */
  max?: number;
  /** 归一化最大值（默认取 items 中最大值） */
  maxValue?: number;
  valueFormatter?: (value: number) => string;
  loading?: boolean;
  empty?: boolean;
  emptyText?: string;
  className?: string;
  /** 条形高度：sm 4px / md 6px */
  barSize?: 'sm' | 'md';
}

/** TopBarList：Top N 排行（自行绘制的水平条排名列表：左标签截断 + 右数值） */
export function TopBarList({
  items,
  max = 8,
  maxValue,
  valueFormatter = formatNumber,
  loading = false,
  empty,
  emptyText = '暂无数据',
  className,
  barSize = 'md',
}: TopBarListProps) {
  if (loading) {
    return (
      <div className={cn('flex flex-col gap-3', className)} aria-busy="true">
        {Array.from({ length: 5 }).map((_, i) => (
          <div key={i} className="flex items-center gap-3">
            <Skeleton className="h-3 w-4" />
            <Skeleton className="h-3 flex-1" />
            <Skeleton className="h-3 w-10" />
          </div>
        ))}
      </div>
    );
  }
  const visible = asArray<TopBarItem>(items)
    .filter((item): item is TopBarItem => item !== null && typeof item === 'object')
    .slice(0, max);
  if (empty || visible.length === 0) {
    return <EmptyState title={emptyText} compact className={className} />;
  }
  const peak = Math.max(1, maxValue ?? Math.max(...visible.map((i) => i.value), 1));
  const barH = barSize === 'sm' ? 'h-1' : 'h-1.5';
  return (
    <ol className={cn('flex min-w-0 flex-col gap-2', className)}>
      {visible.map((item, idx) => {
        const key = item.key ?? (typeof item.label === 'string' ? `${item.label}-${idx}` : String(idx));
        const pct = Math.max(2, Math.min(100, (Math.max(0, item.value) / peak) * 100));
        const style = item.color ? ({ '--bar': item.color } as CSSProperties) : undefined;
        const body = (
          <>
            <span className={cn('tj-nums w-5 shrink-0 text-right font-mono text-caption', idx < 3 ? 'text-cyan-400' : 'text-ink-4')}>
              {String(idx + 1).padStart(2, '0')}
            </span>
            <div className="min-w-0 flex-1">
              <div className="mb-1 flex items-baseline justify-between gap-2">
                <span
                  className="min-w-0 truncate text-small text-ink-2"
                  title={item.title ?? (typeof item.label === 'string' ? item.label : undefined)}
                >
                  {item.label}
                </span>
                <span className="tj-nums shrink-0 font-mono text-small text-ink-1">
                  {valueFormatter(item.value)}
                  {item.sub ? <span className="ml-1.5 font-sans text-caption text-ink-3">{item.sub}</span> : null}
                </span>
              </div>
              <span className={cn('relative block w-full overflow-hidden rounded-full bg-bg-4', barH)} aria-hidden>
                <span
                  className={cn('absolute inset-y-0 left-0 rounded-full bg-[var(--bar)]', !item.color && 'bg-cyan-500')}
                  style={{ width: `${pct}%`, ...(item.color ? { background: 'var(--bar)' } : null) }}
                />
              </span>
            </div>
          </>
        );
        const rowCls = cn(
          'group flex min-w-0 items-start gap-2.5 rounded-sm px-1 py-0.5',
          (item.to || item.onClick) && 'cursor-pointer transition-colors hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_7%,transparent)]',
        );
        return (
          <li key={key} style={style} className="min-w-0">
            {item.to ? (
              <Link to={item.to} className={rowCls}>
                {body}
              </Link>
            ) : item.onClick ? (
              <button type="button" onClick={item.onClick} className={cn(rowCls, 'w-full text-left')}>
                {body}
              </button>
            ) : (
              <div className={rowCls}>{body}</div>
            )}
          </li>
        );
      })}
    </ol>
  );
}
