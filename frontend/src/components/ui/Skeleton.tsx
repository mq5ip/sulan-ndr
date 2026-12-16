import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/cn';

/** 闪烁骨架块 */
export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      aria-hidden
      className={cn(
        'animate-shimmer rounded-sm bg-[linear-gradient(90deg,var(--tj-bg-3)_25%,var(--tj-bg-4)_37%,var(--tj-bg-3)_63%)] bg-[length:200%_100%]',
        className,
      )}
    />
  );
}

export function SkeletonText({ lines = 3, className }: { lines?: number; className?: string }) {
  return (
    <div className={cn('flex flex-col gap-2', className)} aria-hidden>
      {Array.from({ length: lines }).map((_, i) => (
        <Skeleton key={i} className={cn('h-3', i === lines - 1 ? 'w-2/3' : 'w-full')} />
      ))}
    </div>
  );
}

/** 表格加载骨架：默认 6 行 */
export function TableSkeleton({ rows = 6, cols = 5 }: { rows?: number; cols?: number }) {
  return (
    <>
      {Array.from({ length: rows }).map((_, r) => (
        <tr key={r} className="h-10 border-b border-line-1 last:border-b-0">
          {Array.from({ length: cols }).map((__, c) => (
            <td key={c} className="px-3 py-2">
              <Skeleton className={cn('h-3', c === 0 ? 'w-3/4' : c === cols - 1 ? 'w-1/2' : 'w-2/3')} />
            </td>
          ))}
        </tr>
      ))}
    </>
  );
}

/** 行内加载图标 */
export function Spinner({ size = 16, className }: { size?: number; className?: string }) {
  return <Loader2 size={size} className={cn('animate-spin text-cyan-400', className)} aria-hidden />;
}
