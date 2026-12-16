import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

export interface DescriptionItem {
  label: ReactNode;
  value: ReactNode;
  /** 跨列：'full' 或列数 */
  span?: 'full' | 1 | 2 | 3 | 4;
  mono?: boolean;
  copyable?: boolean;
}

export interface DescriptionListProps {
  items: DescriptionItem[];
  columns?: 1 | 2 | 3 | 4;
  className?: string;
}

/** TjDescriptionList：详情页键值对栅格（label 上、value 下） */
export function DescriptionList({ items, columns = 2, className }: DescriptionListProps) {
  const colCls = { 1: 'grid-cols-1', 2: 'grid-cols-2', 3: 'grid-cols-3', 4: 'grid-cols-4' }[columns];
  return (
    <dl className={cn('grid gap-x-5 gap-y-3.5', colCls, className)}>
      {items.map((item, i) => {
        // 仅使用静态类名（Tailwind 不会为动态拼接的类生成 CSS）
        const spanCls =
          item.span === 'full'
            ? 'col-span-full'
            : item.span && item.span > 1
              ? ({ 2: 'col-span-2', 3: 'col-span-3', 4: 'col-span-4' } as const)[
                  Math.min(columns, item.span) as 2 | 3 | 4
                ]
              : undefined;
        return (
          <div key={i} className={cn('min-w-0', spanCls)}>
            <dt className="mb-0.5 text-caption text-ink-3">{item.label}</dt>
            <dd className={cn('break-words text-body text-ink-1', item.mono && 'font-mono text-small leading-5', item.value == null || item.value === '' ? 'text-ink-4' : '')}>
              {item.value == null || item.value === '' ? '—' : item.value}
            </dd>
          </div>
        );
      })}
    </dl>
  );
}
