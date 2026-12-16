import { Check, Monitor } from 'lucide-react';
import { cn } from '@/lib/cn';
import { THEME_PRESETS } from '@/lib/appearance';
import { useAppearanceStore } from '@/stores/appearance';

export interface ThemeQuickSwitchProps {
  className?: string;
  showFollowSystem?: boolean;
  showLabels?: boolean;
  /** 测试标识前缀，默认 theme-quick */
  testIdPrefix?: string;
}

/**
 * 快捷主题切换：四个预设色板按钮 + 可选「跟随系统」。
 * 桌面登录页与外观设置页复用；点击即生效（不刷新页面），偏好写入 localStorage 并跨标签同步。
 */
export function ThemeQuickSwitch({
  className,
  showFollowSystem = false,
  showLabels = false,
  testIdPrefix = 'theme-quick',
}: ThemeQuickSwitchProps) {
  const prefs = useAppearanceStore((s) => s.prefs);
  const resolvedTheme = useAppearanceStore((s) => s.resolvedTheme);
  const setPreset = useAppearanceStore((s) => s.setPreset);
  const setFollowSystem = useAppearanceStore((s) => s.setFollowSystem);

  return (
    <div
      role="group"
      aria-label="快速切换界面主题"
      data-testid={`${testIdPrefix}-switcher`}
      className={cn('flex flex-wrap items-center gap-1.5', className)}
    >
      {THEME_PRESETS.map((preset) => {
        const active = !prefs.followSystem && prefs.preset === preset.id;
        return (
          <button
            key={preset.id}
            type="button"
            onClick={() => setPreset(preset.id)}
            aria-label={`切换主题：${preset.name}`}
            aria-pressed={active}
            title={`${preset.name} · ${preset.tagline}`}
            data-testid={`${testIdPrefix}-${preset.id}`}
            className={cn(
              'group inline-flex h-8 items-center gap-1.5 rounded-full border px-1.5 text-caption transition-colors focus-visible:shadow-focus',
              active
                ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_55%,transparent)] bg-cyan-soft text-ink-1'
                : 'border-line-1 bg-bg-2/60 text-ink-3 hover:border-line-2 hover:text-ink-1',
            )}
          >
            <span className="flex items-center gap-0.5" aria-hidden="true">
              {preset.swatches.map((c, i) => (
                <span
                  key={i}
                  className={cn('block rounded-full border border-line-2', i === 0 ? 'h-4 w-4' : 'h-2.5 w-2.5')}
                  style={{ backgroundColor: c }}
                />
              ))}
            </span>
            {showLabels ? <span className="hidden sm:inline">{preset.name}</span> : null}
            {active ? <Check size={12} className="text-cyan-400" aria-hidden="true" /> : null}
          </button>
        );
      })}
      {showFollowSystem ? (
        <button
          type="button"
          onClick={() => setFollowSystem(!prefs.followSystem)}
          aria-pressed={prefs.followSystem}
          title="根据操作系统浅色/深色偏好自动切换主题"
          data-testid={`${testIdPrefix}-follow`}
          className={cn(
            'inline-flex h-8 items-center gap-1.5 rounded-full border px-2.5 text-caption transition-colors focus-visible:shadow-focus',
            prefs.followSystem
              ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_55%,transparent)] bg-cyan-soft text-ink-1'
              : 'border-line-1 bg-bg-2/60 text-ink-3 hover:border-line-2 hover:text-ink-1',
          )}
        >
          <Monitor size={13} aria-hidden="true" />
          <span>跟随系统</span>
        </button>
      ) : null}
      <span className="sr-only" role="status" aria-live="polite">
        当前生效主题：{THEME_PRESETS.find((p) => p.id === resolvedTheme)?.name ?? resolvedTheme}
      </span>
    </div>
  );
}

export default ThemeQuickSwitch;

