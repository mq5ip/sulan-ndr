import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react';
import { Loader2 } from 'lucide-react';
import { cn } from '@/lib/cn';

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger' | 'outline-danger';
export type ButtonSize = 'sm' | 'md' | 'lg';

const VARIANT: Record<ButtonVariant, string> = {
  primary:
    'bg-cyan-500 text-on-accent hover:bg-cyan-400 active:bg-cyan-700 active:text-on-accent',
  secondary: 'border border-line-2 bg-bg-3 text-ink-1 hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] hover:bg-bg-4',
  ghost: 'text-ink-2 hover:bg-bg-3 hover:text-ink-1',
  danger: 'bg-cinnabar-500 text-on-accent hover:bg-cinnabar-400',
  'outline-danger': 'border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_50%,transparent)] text-cinnabar-400 hover:border-cinnabar-500 hover:bg-cinnabar-soft',
};

const SIZE: Record<ButtonSize, string> = {
  sm: 'h-7 gap-1 px-2.5 text-small',
  md: 'h-8 gap-1.5 px-3 text-body',
  lg: 'h-9 gap-1.5 px-5 text-body',
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
  icon?: ReactNode;
  iconRight?: ReactNode;
}

/** TjButton：主按钮青色实底（深色文字）、次按钮描边、ghost、危险/描边危险 */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = 'secondary', size = 'md', loading = false, icon, iconRight, className, children, disabled, type = 'button', ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(
        'inline-flex select-none items-center justify-center whitespace-nowrap rounded-md font-medium transition-colors duration-150 focus-visible:outline-none disabled:cursor-not-allowed disabled:border-line-2 disabled:bg-bg-3 disabled:text-ink-3 disabled:hover:border-line-2 disabled:hover:bg-bg-3 disabled:hover:text-ink-3',
        VARIANT[variant],
        SIZE[size],
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 size={14} className="shrink-0 animate-spin" aria-hidden /> : icon ? <span className="inline-flex shrink-0 items-center">{icon}</span> : null}
      {children}
      {iconRight ? <span className="inline-flex shrink-0 items-center">{iconRight}</span> : null}
    </button>
  );
});

export interface IconButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'ghost' | 'secondary';
  size?: 'sm' | 'md';
  label: string;
  loading?: boolean;
}

/** 纯图标按钮：必须提供 label（aria-label + 原生 title） */
export const IconButton = forwardRef<HTMLButtonElement, IconButtonProps>(function IconButton(
  { variant = 'ghost', size = 'md', label, loading = false, className, children, disabled, type = 'button', ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      aria-label={label}
      title={label}
      disabled={disabled || loading}
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-md transition-colors duration-150 focus-visible:outline-none disabled:cursor-not-allowed disabled:border-line-2 disabled:bg-bg-3 disabled:text-ink-3 disabled:hover:border-line-2 disabled:hover:bg-bg-3 disabled:hover:text-ink-3',
        variant === 'ghost' ? 'text-ink-2 hover:bg-bg-3 hover:text-ink-1' : 'border border-line-2 bg-bg-3 text-ink-1 hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] hover:bg-bg-4',
        size === 'sm' ? 'h-7 w-7' : 'h-8 w-8',
        className,
      )}
      {...rest}
    >
      {loading ? <Loader2 size={14} className="animate-spin" aria-hidden /> : children}
    </button>
  );
});
