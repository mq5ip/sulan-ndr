import type { CSSProperties, ReactNode } from 'react';
import { AlertTriangle, Inbox, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { cn } from '@/lib/cn';
import { SCREEN_WINDOWS, type ScreenWindow } from '@/types/screen';
import { useNowTick } from '@/pages/screen/hooks';
import { describeFreshness, REALTIME_STALE_AFTER_MS } from '@/pages/screen/realtime';

export type ScreenTone = 'cyan' | 'gold' | 'danger';

const TONE_ACCENT: Record<ScreenTone, string> = {
  cyan: 'var(--tj-cyan-500)',
  gold: 'var(--tj-gold-500)',
  danger: 'var(--tj-cinnabar-500)',
};

const PANEL_TONE_CLASS: Record<ScreenTone, string> = {
  cyan: '',
  gold: 'tj-screen-panel--gold',
  danger: 'tj-screen-panel--danger',
};

// ---------------------------------------------------------------------------
// ScreenHeader：大屏页眉（眉题 + 标题 + 说明 + 右侧操作）
// ---------------------------------------------------------------------------
export interface ScreenHeaderProps {
  eyebrow: string;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
}

export function ScreenHeader({ eyebrow, title, description, children }: ScreenHeaderProps) {
  return (
    <div className="tj-screen-header-row flex h-[52px] shrink-0 items-center justify-between gap-6" data-testid="screen-header">
      <div className="tj-screen-header-main flex min-w-0 items-center gap-5">
        <div className="tj-screen-header-title shrink-0">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-[0.32em] text-gold-500">
            <span className="inline-block h-px w-5 bg-gold-500/60" aria-hidden />
            {eyebrow}
          </div>
          <h1 className="mt-1 font-display text-[28px] font-semibold leading-none tracking-[0.1em] text-ink-1">{title}</h1>
        </div>
        {description ? (
          <p className="tj-screen-header-desc mt-3 max-w-[760px] truncate border-l border-line-2 pl-4 text-screen-small text-ink-3">{description}</p>
        ) : null}
      </div>
      <div className="tj-screen-header-actions flex shrink-0 items-center gap-2.5">{children}</div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// ScreenPanel：玻璃拟态面板（顶部扫描线 + 角标标题）
// ---------------------------------------------------------------------------
export interface ScreenPanelProps {
  title?: ReactNode;
  eyebrow?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
  tone?: ScreenTone;
  /** 传入字符串时在面板主体中显示错误态（有 Retry 时显示重试按钮） */
  error?: string | null;
  onRetry?: () => void;
  retrying?: boolean;
  'data-testid'?: string;
}

export function ScreenPanel({
  title,
  eyebrow,
  subtitle,
  actions,
  children,
  className,
  bodyClassName,
  tone = 'cyan',
  error,
  onRetry,
  retrying = false,
  'data-testid': testId,
}: ScreenPanelProps) {
  const style = { '--panel-accent': TONE_ACCENT[tone] } as CSSProperties;
  return (
    <section
      style={style}
      data-testid={testId}
      className={cn(
        'tj-screen-panel relative flex min-h-0 min-w-0 flex-col overflow-hidden rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-2)_82%,transparent)] backdrop-blur-[6px]',
        PANEL_TONE_CLASS[tone],
        className,
      )}
    >
      {title || eyebrow || actions ? (
        <header className="tj-screen-panel-header flex shrink-0 items-start justify-between gap-3 px-4 pb-1.5 pt-3">
          <div className="tj-screen-panel-heading min-w-0">
            {eyebrow ? (
              <div className="mb-0.5 font-mono text-[10px] uppercase tracking-[0.24em] text-ink-4">{eyebrow}</div>
            ) : null}
            <div className="flex min-w-0 items-center gap-2">
              <span className="h-3.5 w-[2px] shrink-0 rounded-full bg-[color:var(--panel-accent)]" aria-hidden />
              {title ? (
                <h2 className="truncate font-display text-[17px] font-semibold leading-tight tracking-[0.06em] text-ink-1">{title}</h2>
              ) : null}
              {subtitle ? <span className="truncate text-caption text-ink-4">{subtitle}</span> : null}
            </div>
          </div>
          {actions ? <div className="tj-screen-panel-actions flex shrink-0 items-center gap-2">{actions}</div> : null}
        </header>
      ) : null}
      <div className={cn('min-h-0 min-w-0 flex-1', bodyClassName)}>
        {error ? <ScreenError message={error} onRetry={onRetry} retrying={retrying} /> : children}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------------------
// ScreenKpi：大屏 KPI 卡（左侧色条 + 等宽大数字 + 说明）
// ---------------------------------------------------------------------------
export interface ScreenKpiProps {
  label: string;
  value: ReactNode;
  unit?: string;
  sub?: ReactNode;
  icon?: ReactNode;
  color?: string;
  className?: string;
  onClick?: () => void;
  'data-testid'?: string;
}

export function ScreenKpi({ label, value, unit, sub, icon, color = 'var(--tj-cyan-500)', className, onClick, 'data-testid': testId }: ScreenKpiProps) {
  const style = { '--kpi': color } as CSSProperties;
  const content = (
    <>
      <span className="absolute inset-y-0 left-0 w-[2px] bg-[color:var(--kpi)]" aria-hidden />
      <div className="flex items-center justify-between gap-2">
        <span className="tj-screen-kpi-label truncate text-caption tracking-[0.14em] text-ink-3">{label}</span>
        {icon ? (
          <span
            className="tj-screen-kpi-icon flex h-6 w-6 shrink-0 items-center justify-center rounded-sm border border-[color-mix(in_srgb,var(--kpi)_35%,transparent)] bg-[color-mix(in_srgb,var(--kpi)_12%,transparent)] text-[color:var(--kpi)]"
            aria-hidden
          >
            {icon}
          </span>
        ) : null}
      </div>
      <div className="tj-screen-kpi-value-row mt-1.5 flex min-w-0 items-baseline gap-1.5">
        <span className="tj-screen-kpi-value tj-nums truncate font-mono text-[30px] font-semibold leading-none tracking-[0.01em] text-ink-1">{value}</span>
        {unit ? <span className="tj-screen-kpi-unit shrink-0 text-small text-ink-3">{unit}</span> : null}
      </div>
      {sub ? <div className="tj-screen-kpi-sub mt-2 truncate text-caption text-ink-3">{sub}</div> : null}
    </>
  );
  const baseClass = cn(
    'tj-screen-kpi relative flex min-w-0 flex-col overflow-hidden rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-2)_86%,transparent)] px-4 py-3',
    className,
  );
  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        style={style}
        data-testid={testId}
        className={cn(baseClass, 'w-full cursor-pointer text-left transition-colors hover:border-line-2 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500')}
      >
        {content}
      </button>
    );
  }
  return (
    <div style={style} data-testid={testId} className={baseClass}>
      {content}
    </div>
  );
}

// ---------------------------------------------------------------------------
// ScreenBadge：紧凑状态徽标
// ---------------------------------------------------------------------------
export type ScreenBadgeTone = 'cyan' | 'gold' | 'danger' | 'ok' | 'muted' | 'violet';

const BADGE_TONE: Record<ScreenBadgeTone, string> = {
  cyan: 'border-[color-mix(in_srgb,var(--tj-cyan-500)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_10%,transparent)] text-cyan-400',
  gold: 'border-[color-mix(in_srgb,var(--tj-gold-500)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_10%,transparent)] text-gold-500',
  danger: 'border-[color-mix(in_srgb,var(--tj-cinnabar-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_12%,transparent)] text-cinnabar-400',
  ok: 'border-[color-mix(in_srgb,var(--tj-ok)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-ok)_10%,transparent)] text-ok',
  muted: 'border-line-1 bg-bg-3 text-ink-3',
    violet: 'border-[color-mix(in_srgb,var(--tj-simulated)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-simulated)_10%,transparent)] text-simulated',
};

export function ScreenBadge({
  tone = 'muted',
  children,
  dot = false,
  title,
  className,
}: {
  tone?: ScreenBadgeTone;
  children: ReactNode;
  dot?: boolean;
  title?: string;
  className?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        'inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm border px-2 font-mono text-[11px] leading-none tracking-[0.06em]',
        BADGE_TONE[tone],
        className,
      )}
    >
      {dot ? <span className={cn('h-1.5 w-1.5 rounded-full', tone === 'ok' ? 'bg-ok' : tone === 'gold' ? 'bg-gold-500' : tone === 'danger' ? 'bg-cinnabar-500' : 'bg-cyan-400')} aria-hidden /> : null}
      {children}
    </span>
  );
}

// ---------------------------------------------------------------------------
// ScreenWindowSwitch：时间窗切换（实时 / 1H / 6H / 24H / 7D / 30D）
// ---------------------------------------------------------------------------
export function ScreenWindowSwitch({
  value,
  onChange,
  disabled = false,
}: {
  value: ScreenWindow;
  onChange: (next: ScreenWindow) => void;
  disabled?: boolean;
}) {
  return (
    <div
      role="group"
      aria-label="统计时间窗"
      className="inline-flex h-8 items-center rounded-md border border-line-1 bg-bg-2/80 p-0.5"
    >
      {SCREEN_WINDOWS.map((w) => {
        const active = w.key === value;
        return (
          <button
            key={w.key}
            type="button"
            disabled={disabled}
            aria-pressed={active}
            title={w.long}
            data-window={w.key}
            data-testid={w.key === 'realtime' ? 'screen-window-realtime' : undefined}
            onClick={() => onChange(w.key)}
            className={cn(
              'inline-flex h-7 items-center gap-1.5 rounded-sm px-2.5 font-mono text-[11px] tracking-[0.08em] transition-colors focus-visible:outline-none disabled:cursor-not-allowed disabled:text-ink-4',
              active
                ? 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_18%,transparent)] text-cyan-400 shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)]'
                : 'text-ink-3 hover:bg-bg-3 hover:text-ink-1',
            )}
          >
            {w.key === 'realtime' ? (
              <span
                className={cn('h-1.5 w-1.5 shrink-0 rounded-full', active ? 'bg-ok tj-rt-pulse' : 'bg-ok/70')}
                aria-hidden
              />
            ) : null}
            {w.label}
          </button>
        );
      })}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 状态占位：加载 / 错误 / 空态
// ---------------------------------------------------------------------------
export function ScreenSkeleton({ rows = 4, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn('flex flex-col gap-2.5 px-4 py-3', className)} aria-busy="true" aria-label="加载中">
      {Array.from({ length: rows }).map((_, i) => (
        <div key={i} className="flex items-center gap-3">
          <span className="h-4 w-4 shrink-0 animate-pulse rounded-sm bg-bg-4" aria-hidden />
          <span className="h-3 flex-1 animate-pulse rounded-sm bg-bg-4" style={{ animationDelay: i * 90 + 'ms' }} aria-hidden />
          <span className="h-3 w-14 shrink-0 animate-pulse rounded-sm bg-bg-4" style={{ animationDelay: i * 90 + 'ms' }} aria-hidden />
        </div>
      ))}
    </div>
  );
}

export function ScreenError({
  message,
  onRetry,
  retrying = false,
  className,
}: {
  message: string;
  onRetry?: () => void;
  retrying?: boolean;
  className?: string;
}) {
  return (
    <div
      role="alert"
      className={cn('flex h-full min-h-[120px] flex-col items-center justify-center gap-2.5 px-4 py-4 text-center', className)}
    >
      <span className="flex h-9 w-9 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_10%,transparent)] text-cinnabar-400">
        <AlertTriangle size={16} aria-hidden />
      </span>
      <div className="max-w-[360px] text-small leading-relaxed text-ink-2">{message}</div>
      {onRetry ? (
        <Button variant="secondary" size="sm" icon={<RefreshCw size={12} aria-hidden />} loading={retrying} onClick={onRetry}>
          重新加载
        </Button>
      ) : null}
    </div>
  );
}

export function ScreenEmpty({
  title = '暂无数据',
  description,
  icon,
  action,
  className,
}: {
  title?: string;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('flex h-full min-h-[120px] flex-col items-center justify-center gap-2 px-4 py-4 text-center', className)}>
      <span className="flex h-10 w-10 items-center justify-center rounded-full border border-line-1 bg-bg-2 text-ink-4" aria-hidden>
        {icon ?? <Inbox size={18} />}
      </span>
      <div className="font-display text-[15px] font-medium tracking-[0.04em] text-ink-2">{title}</div>
      {description ? <div className="max-w-[420px] text-small leading-relaxed text-ink-3">{description}</div> : null}
      {action ? <div className="mt-1">{action}</div> : null}
    </div>
  );
}

/**
 * T61：查询数据新鲜度（每秒跳动）。
 * 显示「最后更新 HH:MM:SS · 距今 x 秒」；超过阈值（默认 10s）或请求失败时显示「数据陈旧 / 更新失败」并保留旧值。
 */
export function ScreenFreshness({
  updatedAt,
  isError = false,
  loading = false,
  staleAfterMs = REALTIME_STALE_AFTER_MS,
  className,
  'data-testid': testId = 'screen-freshness',
}: {
  updatedAt: number | null | undefined;
  isError?: boolean;
  loading?: boolean;
  staleAfterMs?: number;
  className?: string;
  'data-testid'?: string;
}) {
  const now = useNowTick(1000);
  const f = describeFreshness(updatedAt, now, { failed: isError, loading, staleAfterMs });
  return (
    <span
      data-testid={testId}
      data-stale={f.stale ? 'true' : 'false'}
      data-error={isError ? 'true' : 'false'}
      title={f.label}
      aria-live="off"
      className={cn(
        'inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-sm border px-2 font-mono text-[11px] leading-none tracking-[0.02em]',
        f.stale
          ? 'border-[color-mix(in_srgb,var(--tj-gold-500)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_10%,transparent)] text-gold-500'
          : 'border-line-1 bg-bg-2/60 text-ink-3',
        className,
      )}
    >
      <span
        className={cn('h-1.5 w-1.5 rounded-full', f.stale ? 'bg-gold-500' : isError ? 'bg-cinnabar-500' : 'bg-cyan-400')}
        aria-hidden
      />
      <span className="tj-nums">{f.label}</span>
    </span>
  );
}
