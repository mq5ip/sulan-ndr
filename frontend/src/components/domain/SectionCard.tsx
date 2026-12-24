import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';
import { SkeletonText } from '../ui/Skeleton';

export interface SectionCardProps {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
  /** default：普通卡片；gold：大屏面板（鎏金描边 + 四角角标）；flat：无边框底色块 */
  tone?: 'default' | 'gold' | 'flat';
  /** 内容内边距：none(0) / sm(12px) / md(16px) */
  padding?: 'none' | 'sm' | 'md';
  loading?: boolean;
  loadingRows?: number;
  footer?: ReactNode;
  id?: string;
  'data-testid'?: string;
}

/** SectionCard：标题 + 右侧操作 + 内容（无多余阴影） */
export function SectionCard({
  title,
  description,
  actions,
  children,
  className,
  bodyClassName,
  tone = 'default',
  padding = 'md',
  loading = false,
  loadingRows = 3,
  footer,
  id,
  'data-testid': dataTestId,
}: SectionCardProps) {
  const hasHeader = title !== undefined || actions !== undefined || description !== undefined;
  const padCls = padding === 'none' ? 'p-0' : padding === 'sm' ? 'p-3' : 'p-4';
  return (
    <section
      id={id}
      data-testid={dataTestId}
      className={cn(
        'relative flex min-w-0 flex-col',
        tone === 'flat' ? 'bg-bg-2' : 'rounded-md border bg-bg-2',
        tone === 'default' && 'border-line-1',
        tone === 'gold' && 'tj-corners rounded-lg border-line-gold',
        className,
      )}
    >
      {tone === 'gold' ? (
        <>
          <span className="tj-corner-tr" aria-hidden />
          <span className="tj-corner-bl" aria-hidden />
        </>
      ) : null}
      {hasHeader ? (
        <div
          className={cn(
            'flex min-w-0 shrink-0 flex-wrap items-start justify-between gap-2 px-3 py-2.5 sm:px-4 sm:py-3',
            padding === 'none' ? 'pb-0' : '',
          )}
        >
          <div className="min-w-0">
            {title !== undefined ? (
              <h2 className={cn('text-h2 font-semibold text-ink-1', tone === 'gold' && 'font-display')}>{title}</h2>
            ) : null}
            {description ? <p className="mt-0.5 text-small text-ink-3">{description}</p> : null}
          </div>
          {actions ? <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">{actions}</div> : null}
        </div>
      ) : null}
      <div className={cn('min-w-0 flex-1', hasHeader && padding !== 'none' ? 'px-3 pb-3 sm:px-4 sm:pb-4' : padCls, bodyClassName)}>
        {loading ? <SkeletonText lines={loadingRows} /> : children}
      </div>
      {footer ? <div className="shrink-0 border-t border-line-1 px-4 py-2.5">{footer}</div> : null}
    </section>
  );
}
