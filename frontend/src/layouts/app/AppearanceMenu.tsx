import { useNavigate } from 'react-router-dom';
import * as DropdownMenu from '@radix-ui/react-dropdown-menu';
import { Check, Monitor, Palette, Settings2 } from 'lucide-react';
import { Tooltip } from '@/components/ui/Tooltip';
import { cn } from '@/lib/cn';
import { THEME_PRESETS } from '@/lib/appearance';
import { useAppearanceStore } from '@/stores/appearance';

/**
 * 顶栏外观切换菜单：四个主题预设（Radix RadioGroup，方向键/回车可用）+ 跟随系统 + 外观设置入口。
 * 切换即时生效，无需刷新；偏好由 useAppearanceStore 持久化并跨标签同步。
 */
export function AppearanceMenu() {
  const navigate = useNavigate();
  const prefs = useAppearanceStore((s) => s.prefs);
  const resolvedTheme = useAppearanceStore((s) => s.resolvedTheme);
  const systemDark = useAppearanceStore((s) => s.systemDark);
  const setPreset = useAppearanceStore((s) => s.setPreset);
  const setFollowSystem = useAppearanceStore((s) => s.setFollowSystem);
  const current = THEME_PRESETS.find((p) => p.id === resolvedTheme) ?? THEME_PRESETS[0];

  return (
    <DropdownMenu.Root>
      <Tooltip content={`外观风格 · ${current.name}${prefs.followSystem ? '（跟随系统）' : ''}`}>
        <DropdownMenu.Trigger asChild>
          <button
            type="button"
            aria-label="切换外观风格"
            aria-haspopup="menu"
            data-testid="appearance-menu-trigger"
            className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-bg-3 hover:text-ink-1 data-[state=open]:bg-bg-3 focus-visible:outline-none focus-visible:shadow-focus"
          >
            <Palette size={16} aria-hidden="true" />
          </button>
        </DropdownMenu.Trigger>
      </Tooltip>
      <DropdownMenu.Portal>
        <DropdownMenu.Content
          align="end"
          sideOffset={6}
          collisionPadding={8}
          data-testid="appearance-menu-content"
          className="z-dropdown w-[252px] origin-top-right animate-tj-pop-in rounded-md border border-line-2 bg-bg-2 p-1 shadow-overlay"
        >
          <div className="flex items-center justify-between px-2.5 pb-1.5 pt-1">
            <span className="font-mono text-caption tracking-[0.16em] text-cyan-400">APPEARANCE</span>
            <span className="text-caption text-ink-4">当前 {current.name}</span>
          </div>
          <DropdownMenu.Separator className="my-1 h-px bg-line-1" />
          <DropdownMenu.RadioGroup
            value={prefs.followSystem ? '' : prefs.preset}
            onValueChange={(value) => {
              const preset = THEME_PRESETS.find((p) => p.id === value);
              if (preset) setPreset(preset.id);
            }}
          >
            {THEME_PRESETS.map((preset) => (
              <DropdownMenu.RadioItem
                key={preset.id}
                value={preset.id}
                data-testid={`appearance-radio-${preset.id}`}
                className={cn(
                  'flex h-9 cursor-pointer select-none items-center gap-2 rounded-sm px-2 text-body outline-none transition-colors data-[highlighted]:bg-bg-3',
                  !prefs.followSystem && prefs.preset === preset.id ? 'text-ink-1' : 'text-ink-2',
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
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{preset.name}</span>
                  <span className="block truncate text-caption text-ink-4">{preset.tagline}</span>
                </span>
                <DropdownMenu.ItemIndicator>
                  <Check size={14} className="text-cyan-400" aria-hidden="true" />
                </DropdownMenu.ItemIndicator>
              </DropdownMenu.RadioItem>
            ))}
          </DropdownMenu.RadioGroup>
          <DropdownMenu.Separator className="my-1 h-px bg-line-1" />
          <DropdownMenu.CheckboxItem
            checked={prefs.followSystem}
            onCheckedChange={(checked) => setFollowSystem(checked === true)}
            data-testid="appearance-follow-system"
            className="flex h-8 cursor-pointer select-none items-center gap-2 rounded-sm px-2 text-body text-ink-2 outline-none transition-colors data-[highlighted]:bg-bg-3 data-[highlighted]:text-ink-1"
          >
            <Monitor size={14} aria-hidden="true" />
            <span className="flex-1">跟随系统（当前系统{systemDark ? '深色' : '浅色'}）</span>
            <DropdownMenu.ItemIndicator>
              <Check size={14} className="text-cyan-400" aria-hidden="true" />
            </DropdownMenu.ItemIndicator>
          </DropdownMenu.CheckboxItem>
          <DropdownMenu.Separator className="my-1 h-px bg-line-1" />
          <DropdownMenu.Item
            onSelect={() => navigate('/account/appearance')}
            data-testid="appearance-open-page"
            className="flex h-8 cursor-pointer select-none items-center gap-2 rounded-sm px-2 text-body text-ink-2 outline-none transition-colors data-[highlighted]:bg-bg-3 data-[highlighted]:text-ink-1"
          >
            <Settings2 size={14} aria-hidden="true" />
            <span>外观与风格设置…</span>
          </DropdownMenu.Item>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}

export default AppearanceMenu;

