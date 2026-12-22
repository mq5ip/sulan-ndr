import type { ReactNode } from 'react';
import { Inbox } from 'lucide-react';
import { cn } from '@/lib/cn';

export interface EmptyStateProps {
  icon?: ReactNode;
  title?: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  compact?: boolean;
  className?: string;
}

/** TjEmptyState：图标 + 标题 + 说明 + 可选操作 */
export function EmptyState({ icon, title = '暂无数据', description, action, compact = false, className }: EmptyStateProps) {
  return (
    <div
      className={cn(
        'tj-empty-state flex flex-col items-center justify-center text-center',
        compact ? 'gap-1.5 px-4 py-6' : 'gap-2.5 px-6 py-12',
        className,
      )}
    >
      <div
        className={cn(
          'flex items-center justify-center rounded-full border border-line-1 bg-bg-2 text-ink-4',
          compact ? 'h-9 w-9' : 'h-12 w-12',
        )}
        aria-hidden
      >
        {icon ?? <Inbox size={compact ? 16 : 20} />}
      </div>
      <div className={cn('font-medium text-ink-2', compact ? 'text-small' : 'text-body')}>{title}</div>
      {description ? <div className="max-w-[420px] text-small text-ink-3">{description}</div> : null}
      {action ? <div className="mt-1.5">{action}</div> : null}
    </div>
  );
}
