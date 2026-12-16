import type { ReactNode } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import { X } from 'lucide-react';
import { cn } from '@/lib/cn';
import { IconButton } from './Button';

const SIZES = {
  md: 'sm:max-w-[480px]',
  lg: 'sm:max-w-[640px]',
  xl: 'sm:max-w-[820px]',
} as const;

export interface DrawerProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  description?: ReactNode;
  size?: keyof typeof SIZES;
  children?: ReactNode;
  footer?: ReactNode;
  headerExtra?: ReactNode;
  className?: string;
  bodyClassName?: string;
}

/**
 * TjDrawer：右侧抽屉（480 / 640 / 820）。Esc 或点击遮罩关闭。
 * 详情类页面可用 ?drawer=alert:{id} 同步深链（见 hooks/useDrawerParam）。
 */
export function Drawer({ open, onOpenChange, title, description, size = 'md', children, footer, headerExtra, className, bodyClassName }: DrawerProps) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-drawer bg-scrim backdrop-blur-[1px]" />
        <Dialog.Content
          className={cn(
            'fixed inset-y-0 right-0 z-drawer flex w-full flex-col border-l border-line-2 bg-bg-1 shadow-overlay outline-none animate-tj-fade-in-right',
            SIZES[size],
            className,
          )}
        >
          <div className="flex shrink-0 items-start justify-between gap-3 border-b border-line-1 px-5 py-3.5">
            <div className="min-w-0 flex-1">
              <Dialog.Title className="truncate text-h2 font-medium text-ink-1">{title}</Dialog.Title>
              {description ? <Dialog.Description className="mt-0.5 text-small text-ink-3">{description}</Dialog.Description> : null}
            </div>
            <div className="flex shrink-0 items-center gap-1">
              {headerExtra}
              <Dialog.Close asChild>
                <IconButton label="关闭" size="sm">
                  <X size={15} aria-hidden />
                </IconButton>
              </Dialog.Close>
            </div>
          </div>
          <div className={cn('tj-scroll min-h-0 flex-1 overflow-y-auto px-5 py-4', bodyClassName)}>{children}</div>
          {footer ? <div className="flex shrink-0 items-center justify-end gap-2 border-t border-line-1 px-5 py-3">{footer}</div> : null}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
