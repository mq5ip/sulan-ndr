import { useEffect, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { cn } from '@/lib/cn';

export interface ScreenDetailDialogProps {
  open: boolean;
  title: string;
  eyebrow?: string;
  onClose: () => void;
  children: ReactNode;
  testId?: string;
  panelClassName?: string;
}

/**
 * 态势大屏“详细查看”浮层。
 *
 * 与缩放/平移视图解耦：浮层挂载在页面根部，不进入画布手势链；
 * 支持 Escape 与遮罩点击关闭，关闭后把焦点还给触发按钮。
 */
export function ScreenDetailDialog({
  open,
  title,
  eyebrow,
  onClose,
  children,
  testId = 'screen-detail',
  panelClassName,
}: ScreenDetailDialogProps) {
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return undefined;
    const restoreTo = document.activeElement as HTMLElement | null;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    panelRef.current?.focus();
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      restoreTo?.focus?.();
    };
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="tj-screen-detail fixed inset-0 z-[80] flex items-center justify-center p-6"
      data-testid={testId}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-label={title}
        tabIndex={-1}
        data-testid={`${testId}-panel`}
        className={cn(
          'tj-screen-detail__panel relative flex max-h-[86vh] w-full max-w-[1180px] flex-col overflow-hidden rounded-md border border-line-1 bg-bg-1/95 shadow-[0_28px_90px_-32px_var(--tj-shadow-color)] backdrop-blur-[10px] focus:outline-none',
          panelClassName,
        )}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <header className="flex shrink-0 items-start justify-between gap-4 border-b border-line-1 px-5 py-3.5">
          <div className="min-w-0">
            {eyebrow ? (
              <div className="font-mono text-[10px] uppercase tracking-[0.24em] text-ink-4">{eyebrow}</div>
            ) : null}
            <h2 className="mt-1 truncate font-display text-[19px] font-semibold tracking-[0.05em] text-ink-1">{title}</h2>
          </div>
          <button
            type="button"
            aria-label="关闭详细查看"
            title="关闭 (Esc)"
            data-testid={`${testId}-close`}
            onClick={onClose}
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-sm border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
          >
            <X size={15} aria-hidden />
          </button>
        </header>
        <div className="tj-screen-detail__body min-h-0 flex-1 px-3 py-3">{children}</div>
      </div>
    </div>
  );
}
