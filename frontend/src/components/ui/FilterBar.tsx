import type { ReactNode } from 'react';
import { RefreshCw, SlidersHorizontal } from 'lucide-react';
import { cn } from '@/lib/cn';
import { Button } from './Button';

export interface FilterBarProps {
  /** 搜索框与筛选下拉（通常由 Input + Select 组合，值来自 useUrlParam） */
  children?: ReactNode;
  /** 右侧主操作（新建、导出…） */
  actions?: ReactNode;
  /** 结果统计（"共 128 条" / "查询耗时 42ms"） */
  stats?: ReactNode;
  loading?: boolean;
  onRefresh?: () => void;
  className?: string;
}

/**
 * TjFilterBar：筛选条（搜索 + 下拉 + 刷新 + 结果统计）。
 * 约定：筛选状态由 hooks/useUrlParam 同步到 URL query，刷新/分享可复现。
 */
export function FilterBar({ children, actions, stats, loading = false, onRefresh, className }: FilterBarProps) {
  return (
    <section
      aria-label="筛选条件"
      className={cn(
        'flex flex-wrap items-center gap-2 rounded-md border border-line-1 bg-bg-2 px-3 py-2.5',
        className,
      )}
    >
      <span className="mr-0.5 inline-flex items-center gap-1.5 text-small text-ink-3" aria-hidden>
        <SlidersHorizontal size={13} />
      </span>
      <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">{children}</div>
      <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
        {stats ? <span className="tj-nums whitespace-nowrap text-small text-ink-3">{stats}</span> : null}
        {onRefresh ? (
          <Button
            variant="ghost"
            size="sm"
            icon={<RefreshCw size={13} className={cn(loading && 'animate-spin')} aria-hidden />}
            onClick={onRefresh}
            disabled={loading}
          >
            刷新
          </Button>
        ) : null}
        {actions}
      </div>
    </section>
  );
}
