import type { ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { cn } from '@/lib/cn';
import { IconButton } from './Button';

const SIZES = {
  sm: 'max-w-[420px]',
  md: 'max-w-[640px]',
  lg: 'max-w-[860px]',
  xl: 'max-w-[1080px]',
} as const;

export interface ModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  size?: keyof typeof SIZES;
  footer?: ReactNode;
  children?: ReactNode;
  hideClose?: boolean;
  className?: string;
  bodyClassName?: string;
}

/**
 * TjModal：居中模态框（默认最大 640px）。
 * 规范：点击遮罩不关闭；Esc 关闭；标题必填（可访问性）。
 */
export function Modal({ open, onOpenChange, title, description, size = 'md', footer, children, hideClose = false, className, bodyClassName }: ModalProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-modal bg-scrim backdrop-blur-[2px]" />
        <Dialog.Content
          onPointerDownOutside={(e) => e.preventDefault()}
          onInteractOutside={(e) => e.preventDefault()}
          className={cn(
            'fixed left-1/2 top-1/2 z-modal flex max-h-[calc(100vh-64px)] w-[calc(100vw-32px)] -translate-x-1/2 -translate-y-1/2 flex-col rounded-lg border border-line-2 bg-bg-1 shadow-overlay animate-tj-fade-in-scale focus:outline-none',
            SIZES[size],
            className,
          )}
        >
          <div className="flex items-start justify-between gap-3 border-b border-line-1 px-5 py-3.5">
            <div className="min-w-0">
              <Dialog.Title className="truncate text-h2 font-medium text-ink-1">{title}</Dialog.Title>
              {description ? <Dialog.Description className="mt-0.5 text-small text-ink-3">{description}</Dialog.Description> : null}
            </div>
            {!hideClose ? (
              <Dialog.Close asChild>
                <IconButton label="关闭" size="sm" className="-mr-1 -mt-0.5">
                  <X size={15} aria-hidden />
                </IconButton>
              </Dialog.Close>
            ) : null}
          </div>
          <div className={cn('tj-scroll min-h-0 flex-1 overflow-y-auto px-5 py-4', bodyClassName)}>{children}</div>
          {footer ? <div className="flex shrink-0 items-center justify-end gap-2 border-t border-line-1 px-5 py-3">{footer}</div> : null}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
