import type { ReactNode } from 'react';
import { AlertTriangle, Info, Radio, ShieldAlert, Volume2, WifiOff, X } from 'lucide-react';
import { cn } from '@/lib/cn';

export type BannerTone = 'sim' | 'demo' | 'readonly' | 'ws' | 'fallback' | 'info' | 'danger' | 'warn';

interface ToneMeta {
  cls: string;
  icon: ReactNode;
  role: 'status' | 'alert';
}

const TONES: Record<BannerTone, ToneMeta> = {
  sim: {
    cls: 'border-[color-mix(in_srgb,var(--tj-simulated)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-simulated)_14%,var(--tj-bg-1))] text-simulated',
    icon: <ShieldAlert size={13} aria-hidden />,
    role: 'status',
  },
  demo: {
    cls: 'border-[color-mix(in_srgb,var(--tj-gold-500)_25%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_12%,var(--tj-bg-1))] text-gold-500',
    icon: <Info size={13} aria-hidden />,
    role: 'status',
  },
  readonly: {
    cls: 'border-line-1 bg-bg-2 text-ink-3',
    icon: <Info size={13} aria-hidden />,
    role: 'status',
  },
  ws: {
    cls: 'border-[color-mix(in_srgb,var(--tj-sev-high)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-sev-high)_14%,var(--tj-bg-1))] text-sev-high',
    icon: <WifiOff size={13} aria-hidden />,
    role: 'status',
  },
  fallback: {
    cls: 'border-[color-mix(in_srgb,var(--tj-sev-high)_30%,transparent)] bg-[color-mix(in_srgb,var(--tj-sev-high)_12%,var(--tj-bg-1))] text-sev-high',
    icon: <AlertTriangle size={13} aria-hidden />,
    role: 'status',
  },
  info: {
    cls: 'border-[color-mix(in_srgb,var(--tj-cyan-500)_25%,transparent)] bg-cyan-soft text-cyan-400',
    icon: <Info size={13} aria-hidden />,
    role: 'status',
  },
  danger: {
    cls: 'border-[color-mix(in_srgb,var(--tj-cinnabar-500)_35%,transparent)] bg-cinnabar-soft text-cinnabar-500',
    icon: <AlertTriangle size={13} aria-hidden />,
    role: 'alert',
  },
  warn: {
    cls: 'border-[color-mix(in_srgb,var(--tj-gold-500)_30%,transparent)] bg-gold-soft text-gold-500',
    icon: <AlertTriangle size={13} aria-hidden />,
    role: 'status',
  },
};

export interface BannerProps {
  tone?: BannerTone;
  children: ReactNode;
  /** 可选标题行（显示在正文上方，加粗） */
  title?: ReactNode;
  icon?: ReactNode | false;
  action?: ReactNode;
  onClose?: () => void;
  className?: string;
  /** 无边框内嵌样式（用于卡片内部） */
  inline?: boolean;
}

/** TjBanner：全局/局部提示条（演示模式、只读、WS 断线、AI 降级…） */
export function Banner({ tone = 'info', title, children, icon, action, onClose, className, inline = false }: BannerProps) {
  const meta = TONES[tone];
  return (
    <div
      role={meta.role}
      className={cn(
        'flex items-center gap-2 text-small',
        inline ? 'rounded-md border px-2.5 py-1.5' : 'border-b px-4 py-1',
        meta.cls,
        className,
      )}
    >
      {icon === false ? null : <span className="inline-flex shrink-0 items-center">{icon ?? meta.icon}</span>}
      <span className="min-w-0 flex-1 leading-5">
        {title ? <span className="block font-medium">{title}</span> : null}
        <span className="block">{children}</span>
      </span>
      {action ? <span className="shrink-0">{action}</span> : null}
      {onClose ? (
        <button type="button" onClick={onClose} aria-label="关闭提示" className="inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-sm opacity-70 hover:bg-bg-3 hover:opacity-100">
          <X size={12} aria-hidden />
        </button>
      ) : null}
    </div>
  );
}

/** 语音播报占位图标（供文档引用） */
export const BannerIcons = { Radio, Volume2 };
