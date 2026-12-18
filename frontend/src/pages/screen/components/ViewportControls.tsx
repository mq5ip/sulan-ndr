import type { ReactNode } from 'react';
import { Maximize2, Minus, Plus, RotateCcw } from 'lucide-react';
import { cn } from '@/lib/cn';

export interface ViewportControlsProps {
  /** 当前缩放百分比（100 = 原始比例） */
  percent: number;
  onZoomIn: () => void;
  onZoomOut: () => void;
  onReset: () => void;
  canZoomIn?: boolean;
  canZoomOut?: boolean;
  canReset?: boolean;
  /** 额外按钮（如“详细查看” / “暂停轮播”），渲染在复位之后 */
  extra?: ReactNode;
  className?: string;
  /** 用 aria-live=polite 播报缩放比例（按钮 / 键盘驱动的场景开启；轮播 / 漫游驱动的场景关闭） */
  live?: boolean;
  /** data-testid 前缀：${prefix}-zoom-in / zoom-out / zoom-reset / zoom-percent */
  testIdPrefix?: string;
  /** 是否显示“复位”文字（窄屏可只留图标） */
  showResetLabel?: boolean;
}

/**
 * 缩放 / 平移工具条：放大、缩小、当前比例、复位。
 * 带 data-zoom-pan-ignore，父级 useZoomPan 的手势不会把它当作画布。
 */
export function ViewportControls({
  percent,
  onZoomIn,
  onZoomOut,
  onReset,
  canZoomIn = true,
  canZoomOut = true,
  canReset = true,
  extra,
  className,
  live = true,
  testIdPrefix = 'screen-viewport',
  showResetLabel = true,
}: ViewportControlsProps) {
  const btn =
    'inline-flex h-6 min-w-6 items-center justify-center gap-1 rounded-sm px-1.5 font-mono text-[11px] leading-none text-ink-3 transition-colors hover:bg-bg-4 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[color:var(--tj-cyan-500)] disabled:cursor-not-allowed disabled:bg-bg-3 disabled:text-ink-3 disabled:hover:bg-transparent';
  return (
    <div
      role="group"
      aria-label="视图缩放与平移"
      data-zoom-pan-ignore
      data-zoom-pan-wheel-ignore
      data-testid={`${testIdPrefix}-controls`}
      className={cn(
        'tj-viewport-controls inline-flex items-center gap-0.5 rounded-sm border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-2)_88%,transparent)] p-0.5 backdrop-blur-[6px]',
        className,
      )}
      onPointerDown={(e) => e.stopPropagation()}
      onClick={(e) => e.stopPropagation()}
      onDoubleClick={(e) => e.stopPropagation()}
    >
      <button
        type="button"
        className={btn}
        aria-label="缩小视图"
        title="缩小 (−)"
        data-testid={`${testIdPrefix}-zoom-out`}
        disabled={!canZoomOut}
        onClick={onZoomOut}
      >
        <Minus size={12} aria-hidden />
      </button>
      <span
        className="tj-viewport-percent min-w-[42px] px-1 text-center font-mono text-[11px] leading-none text-ink-2 tabular-nums"
        data-testid={`${testIdPrefix}-zoom-percent`}
        aria-live={live ? 'polite' : undefined}
        aria-atomic="true"
        title="当前缩放比例"
      >
        {percent}%
      </span>
      <button
        type="button"
        className={btn}
        aria-label="放大视图"
        title="放大 (+)"
        data-testid={`${testIdPrefix}-zoom-in`}
        disabled={!canZoomIn}
        onClick={onZoomIn}
      >
        <Plus size={12} aria-hidden />
      </button>
      <span className="mx-0.5 h-3.5 w-px bg-line-1" aria-hidden />
      <button
        type="button"
        className={btn}
        aria-label="复位视图"
        title="复位视图 (0)"
        data-testid={`${testIdPrefix}-zoom-reset`}
        disabled={!canReset}
        onClick={onReset}
      >
        <RotateCcw size={11} aria-hidden />
        {showResetLabel ? <span>复位</span> : null}
      </button>
      {extra}
    </div>
  );
}

/** 详细查看对话框里的放大图标（与 ViewportControls 配套的语义按钮） */
export function DetailViewIcon() {
  return <Maximize2 size={11} aria-hidden />;
}
