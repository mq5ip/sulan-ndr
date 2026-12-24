import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight } from 'lucide-react';
import { cn } from '@/lib/cn';

export interface PageCrumb {
  label: string;
  to?: string;
}

export interface PageHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  breadcrumb?: PageCrumb[];
  icon?: ReactNode;
  className?: string;
}

/** PageHeader：页面标题 + 一句话说明 + 右侧操作区 */
export function PageHeader({ title, description, actions, meta, breadcrumb, icon, className }: PageHeaderProps) {
  return (
    <header className={cn('flex flex-col gap-2', className)}>
      {breadcrumb && breadcrumb.length > 0 ? (
        <nav aria-label="面包屑" className="flex flex-wrap items-center gap-1 text-caption text-ink-3">
          {breadcrumb.map((c, i) => (
            <span key={`${c.label}-${i}`} className="inline-flex items-center gap-1">
              {i > 0 ? <ChevronRight size={11} className="text-ink-4" aria-hidden /> : null}
              {c.to ? (
                <Link to={c.to} className="transition-colors hover:text-cyan-400">
                  {c.label}
                </Link>
              ) : (
                <span className="text-ink-2">{c.label}</span>
              )}
            </span>
          ))}
        </nav>
      ) : null}
      <div className="flex min-w-0 flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="flex min-w-0 items-center gap-2 text-h1 font-semibold tracking-tight text-ink-1 max-sm:text-[22px]">
            {icon ? <span className="inline-flex shrink-0 items-center text-cyan-400">{icon}</span> : null}
            <span className="min-w-0 break-words">{title}</span>
          </h1>
          {description ? <p className="mt-1 max-w-[80ch] text-body text-ink-3">{description}</p> : null}
          {meta ? <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-small text-ink-3">{meta}</div> : null}
        </div>
        {actions ? <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
    </header>
  );
}
