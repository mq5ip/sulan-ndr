import type { CSSProperties, ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { EmptyState } from '../ui/EmptyState';
import { Skeleton } from '../ui/Skeleton';
import { SectionCard } from './SectionCard';

export interface ChartCardProps {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  /** 图表区高度（px 或 CSS 值），默认 280 */
  height?: number | string;
  loading?: boolean;
  /** 无数据时展示空态（而不是空白画布） */
  empty?: boolean;
  emptyTitle?: string;
  emptyDescription?: ReactNode;
  /** 大屏鎏金面板样式 */
  tone?: 'default' | 'gold';
  className?: string;
  bodyClassName?: string;
}

/** ChartCard：图表容器（统一高度、加载、空态、透明底） */
export function ChartCard({
  title,
  description,
  actions,
  children,
  height = 280,
  loading = false,
  empty = false,
  emptyTitle = '暂无数据',
  emptyDescription,
  tone = 'default',
  className,
  bodyClassName,
}: ChartCardProps) {
  const style: CSSProperties = typeof height === 'number' ? { height: `${height}px` } : { height };
  return (
    <SectionCard
      title={title}
      description={description}
      actions={actions}
      tone={tone}
      padding="sm"
      className={cn('min-w-0', className)}
      bodyClassName={cn('flex flex-col', bodyClassName)}
    >
      <div style={style} className="relative min-h-0 w-full">
        {loading ? (
          <Skeleton className="h-full w-full" />
        ) : empty ? (
          <EmptyState title={emptyTitle} description={emptyDescription} compact className="h-full" />
        ) : (
          children
        )}
      </div>
    </SectionCard>
  );
}
