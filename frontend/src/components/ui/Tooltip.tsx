import type { ReactNode } from 'react';
import * as TooltipPrimitive from '@radix-ui/react-tooltip';

/** 应用根部包一层（延迟 200ms）。 */
export const TooltipProvider = TooltipPrimitive.Provider;

export interface TooltipProps {
  content: ReactNode;
  children: ReactNode;
  side?: 'top' | 'right' | 'bottom' | 'left';
  disabled?: boolean;
  delayDuration?: number;
}

/** 轻提示：深底(bg-0) + 细描边，200ms 延迟；disabled 或空内容时直接透传 children。 */
export function Tooltip({ content, children, side = 'top', disabled = false, delayDuration = 200 }: TooltipProps) {
  if (disabled || content === null || content === undefined || content === '') return <>{children}</>;
  return (
    <TooltipPrimitive.Root delayDuration={delayDuration}>
      <TooltipPrimitive.Trigger asChild>{children}</TooltipPrimitive.Trigger>
      <TooltipPrimitive.Portal>
        <TooltipPrimitive.Content
          side={side}
          sideOffset={6}
          collisionPadding={8}
          className="z-tooltip max-w-[280px] rounded-md border border-line-2 bg-bg-0 px-2 py-1 text-small text-ink-1 shadow-overlay animate-tj-fade-in"
        >
          {content}
        </TooltipPrimitive.Content>
      </TooltipPrimitive.Portal>
    </TooltipPrimitive.Root>
  );
}
