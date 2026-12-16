import type { CSSProperties, KeyboardEvent } from 'react';
import { cn } from '@/lib/cn';

export interface KillChainPhaseDef {
  key: string;
  label: string;
  color: string;
}

/** 杀伤链 10 阶段（顺序固定，DESIGN_SYSTEM §9.4 阶段色） */
export const KILL_CHAIN_PHASES: KillChainPhaseDef[] = [
  { key: 'recon', label: '侦察', color: 'var(--tj-sev-low)' },
  { key: 'initial_access', label: '初始访问', color: 'var(--tj-gold-500)' },
  { key: 'execution', label: '执行', color: 'var(--tj-sev-high)' },
  { key: 'persistence', label: '持久化', color: 'var(--tj-simulated)' },
  { key: 'privilege_escalation', label: '权限提升', color: 'var(--tj-chart-7)' },
  { key: 'lateral_movement', label: '横向移动', color: 'var(--tj-cyan-500)' },
  { key: 'command_and_control', label: '命令与控制', color: 'var(--tj-cinnabar-500)' },
  { key: 'exfiltration', label: '数据渗出', color: 'var(--tj-cinnabar-600)' },
  { key: 'impact', label: '影响', color: 'var(--tj-cinnabar-500)' },
  { key: 'unknown', label: '未知', color: 'var(--tj-sev-info)' },
];

export function killChainLabel(key: string | null | undefined): string {
  if (!key) return '未知';
  return KILL_CHAIN_PHASES.find((p) => p.key === key)?.label ?? key;
}

export function killChainColor(key: string | null | undefined): string {
  if (!key) return 'var(--tj-sev-info)';
  return KILL_CHAIN_PHASES.find((p) => p.key === key)?.color ?? 'var(--tj-sev-info)';
}

export interface KillChainRibbonProps {
  /** 命中阶段（按键值或中文标签） */
  phases: string[];
  /** 各阶段命中次数（可选，显示小计数） */
  counts?: Record<string, number>;
  /** 点击命中阶段过滤 */
  onSelect?: (phase: string) => void;
  selected?: string | null;
  className?: string;
  /** 紧凑模式（大屏/卡片头部） */
  compact?: boolean;
}

/** KillChainRibbon：10 阶段横条，命中阶段点亮，可点击过滤 */
export function KillChainRibbon({ phases, counts, onSelect, selected = null, className, compact = false }: KillChainRibbonProps) {
  const active = new Set(phases);
  return (
    <div
      role="list"
      aria-label="杀伤链阶段"
      className={cn('flex w-full flex-wrap items-stretch gap-1', className)}
    >
      {KILL_CHAIN_PHASES.map((p, i) => {
        const count = counts?.[p.key] ?? 0;
        const hit = active.has(p.key) || count > 0;
        const isSelected = selected === p.key;
        const clickable = hit && Boolean(onSelect);
        const style = { '--kc': p.color } as CSSProperties;
        const cls = cn(
          'group relative flex min-w-[56px] flex-1 shrink-0 flex-col items-center justify-center gap-0.5 rounded-sm border text-center transition-colors',
          compact ? 'px-1 py-1' : 'px-1 py-1.5',
          hit
            ? 'border-[color-mix(in_srgb,var(--kc)_45%,transparent)] bg-[color-mix(in_srgb,var(--kc)_15%,transparent)]'
            : 'border-line-1 bg-bg-2',
          clickable ? 'cursor-pointer hover:border-[color-mix(in_srgb,var(--kc)_70%,transparent)]' : 'cursor-default',
          isSelected && 'ring-1 ring-cyan-400 ring-offset-1 ring-offset-bg-2',
        );
        const body = (
          <>
            <span className={cn('tj-nums font-mono leading-none', compact ? 'text-[10px]' : 'text-caption', hit ? 'text-[color:var(--kc)]' : 'text-ink-4')}>
              {String(i + 1).padStart(2, '0')}
              {count > 1 ? <span className="ml-0.5">·{count}</span> : null}
            </span>
            <span className={cn('whitespace-nowrap leading-tight', compact ? 'text-caption' : 'text-small', hit ? 'font-medium text-[color:var(--kc)]' : 'text-ink-4')}>
              {p.label}
            </span>
          </>
        );
        if (clickable) {
          return (
            <button
              key={p.key}
              type="button"
              role="listitem"
              style={style}
              aria-pressed={isSelected}
              title={`${p.label}${count ? ` · ${count} 次` : ''}（点击过滤）`}
              className={cls}
              onClick={() => onSelect?.(p.key)}
              onKeyDown={(e: KeyboardEvent<HTMLButtonElement>) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelect?.(p.key);
                }
              }}
            >
              {body}
            </button>
          );
        }
        return (
          <div key={p.key} role="listitem" style={style} title={p.label} className={cls}>
            {body}
          </div>
        );
      })}
    </div>
  );
}
