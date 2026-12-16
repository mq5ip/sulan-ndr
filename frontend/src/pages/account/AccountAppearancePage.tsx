import { useRef, type KeyboardEvent } from 'react';
import {
  Check,
  Contrast,
  Gauge,
  Monitor,
  Palette,
  RotateCcw,
  ScanEye,
  Sparkles,
  Type,
} from 'lucide-react';
import { PageHeader, SectionCard } from '@/components/domain';
import { Button, Switch, Tag } from '@/components/ui';
import { cn } from '@/lib/cn';
import {
  DENSITY_OPTIONS,
  FONT_SCALE_OPTIONS,
  THEME_PRESETS,
  getThemePreset,
  type DensityId,
  type FontScaleId,
  type ThemeId,
} from '@/lib/appearance';
import { useAppearanceStore } from '@/stores/appearance';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';

/** 主题卡片内的迷你界面预览：基底 + 强调色线条 + 告警点，色值取自预设静态色板。 */
function ThemeCardPreview({ swatches }: { swatches: readonly [string, string, string, string] }) {
  const [bg, accent, accent2, alert] = swatches;
  return (
    <div
      aria-hidden="true"
      className="relative h-[104px] overflow-hidden rounded-md border border-line-1"
      style={{ backgroundColor: bg }}
    >
      <div className="flex h-6 items-center gap-1.5 border-b px-2.5" style={{ borderColor: accent + '33' }}>
        <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: accent }} />
        <span className="h-1.5 w-12 rounded-full opacity-70" style={{ backgroundColor: accent2 }} />
        <span className="ml-auto h-1.5 w-6 rounded-full opacity-40" style={{ backgroundColor: accent }} />
        <span className="h-2 w-2 rounded-full" style={{ backgroundColor: alert }} />
      </div>
      <div className="absolute inset-y-6 left-0 w-[22%] border-r p-2" style={{ borderColor: accent + '22' }}>
        <div className="mb-1.5 h-1.5 w-4/5 rounded-full" style={{ backgroundColor: accent }} />
        <div className="mb-1 h-1 w-full rounded-full opacity-40" style={{ backgroundColor: accent2 }} />
        <div className="mb-1 h-1 w-3/4 rounded-full opacity-30" style={{ backgroundColor: accent2 }} />
        <div className="mb-1 h-1 w-5/6 rounded-full opacity-30" style={{ backgroundColor: accent2 }} />
        <div className="h-1 w-2/3 rounded-full opacity-30" style={{ backgroundColor: accent2 }} />
      </div>
      <div className="absolute inset-y-6 left-[22%] right-0 p-2.5">
        <div className="grid grid-cols-3 gap-1.5">
          {[0, 1, 2].map((i) => (
            <div
              key={i}
              className="rounded-sm border p-1.5"
              style={{ borderColor: accent + '2a', backgroundColor: accent + '0d' }}
            >
              <div className="mb-1 h-1 w-2/3 rounded-full opacity-50" style={{ backgroundColor: accent2 }} />
              <div className="h-2 w-1/2 rounded-sm" style={{ backgroundColor: i === 2 ? alert : accent }} />
            </div>
          ))}
        </div>
        <div className="mt-2 flex items-end gap-1">
          {[38, 56, 44, 72, 60, 86, 52, 66, 48, 78].map((h, i) => (
            <span
              key={i}
              className="flex-1 rounded-t-[2px]"
              style={{ height: `${Math.round(h * 0.42)}px`, backgroundColor: accent, opacity: 0.35 + (i % 3) * 0.2 }}
            />
          ))}
        </div>
      </div>
    </div>
  );
}

/** 外观设置页：主题预设、跟随系统、密度、字号、减少动效；偏好仅保存在本浏览器并跨标签同步。 */
export function AccountAppearancePage() {
  useDocumentTitle('外观与风格');
  const prefs = useAppearanceStore((s) => s.prefs);
  const systemDark = useAppearanceStore((s) => s.systemDark);
  const systemReduceMotion = useAppearanceStore((s) => s.systemReduceMotion);
  const resolvedTheme = useAppearanceStore((s) => s.resolvedTheme);
  const mode = useAppearanceStore((s) => s.mode);
  const effectiveReduceMotion = useAppearanceStore((s) => s.effectiveReduceMotion);
  const setPreset = useAppearanceStore((s) => s.setPreset);
  const setFollowSystem = useAppearanceStore((s) => s.setFollowSystem);
  const setDensity = useAppearanceStore((s) => s.setDensity);
  const setFontScale = useAppearanceStore((s) => s.setFontScale);
  const setReduceMotion = useAppearanceStore((s) => s.setReduceMotion);
  const resetAppearance = useAppearanceStore((s) => s.resetAppearance);
  const cardRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const current = getThemePreset(resolvedTheme);

  const handleThemeKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const keys = ['ArrowRight', 'ArrowDown', 'ArrowLeft', 'ArrowUp', 'Home', 'End'];
    if (!keys.includes(event.key)) return;
    event.preventDefault();
    const total = THEME_PRESETS.length;
    let next = index;
    if (event.key === 'ArrowRight' || event.key === 'ArrowDown') next = (index + 1) % total;
    else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') next = (index - 1 + total) % total;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = total - 1;
    const target = THEME_PRESETS[next];
    setPreset(target.id as ThemeId);
    cardRefs.current[next]?.focus();
  };

  const isDefault =
    prefs.preset === 'xuanqing' &&
    !prefs.followSystem &&
    prefs.density === 'comfortable' &&
    prefs.fontScale === 'standard' &&
    !prefs.reduceMotion;

  return (
    <div className="space-y-5" data-testid="appearance-page">
      <PageHeader
        breadcrumb={[{ label: '控制台' }, { label: '外观与风格' }]}
        icon={<Palette size={20} aria-hidden="true" />}
        title="外观与风格"
        description="选择指挥台主题、密度、字号与动效偏好。切换即时生效，无需刷新页面；偏好保存在本浏览器并同步到其它标签页。"
        meta={
          <>
            <Tag tone="cyan">本地偏好 · 不写入服务端</Tag>
            <span className="text-caption text-ink-4">当前生效主题：{current.name}（{mode === 'light' ? '浅色' : '深色'}）</span>
          </>
        }
        actions={
          <Button
            variant="secondary"
            size="md"
            icon={<RotateCcw size={14} aria-hidden="true" />}
            onClick={resetAppearance}
            disabled={isDefault}
            data-testid="appearance-reset"
          >
            恢复默认
          </Button>
        }
      />

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="min-w-0 space-y-5">
          <SectionCard
            title="主题预设"
            description="四套风格共用同一套语义 token，所有页面、弹层、图表与态势大屏随之联动。"
            actions={
              <Tag tone={prefs.followSystem ? 'gold' : 'neutral'}>
                {prefs.followSystem ? '跟随系统' : '手动选择'}
              </Tag>
            }
          >
            <div
              role="radiogroup"
              aria-label="主题预设"
              data-testid="appearance-theme-grid"
              className="grid grid-cols-1 gap-3 sm:grid-cols-2"
            >
              {THEME_PRESETS.map((preset, index) => {
                const selected = !prefs.followSystem && prefs.preset === preset.id;
                return (
                  <button
                    key={preset.id}
                    ref={(el) => {
                      cardRefs.current[index] = el;
                    }}
                    type="button"
                    role="radio"
                    aria-checked={selected}
                    aria-label={`主题：${preset.name}（${preset.mode === 'light' ? '浅色' : '深色'}）`}
                    tabIndex={selected ? 0 : -1}
                    onClick={() => setPreset(preset.id)}
                    onKeyDown={(e) => handleThemeKeyDown(e, index)}
                    data-testid={`appearance-theme-${preset.id}`}
                    className={cn(
                      'group flex min-w-0 flex-col gap-3 rounded-lg border p-3 text-left transition-all focus-visible:outline-none focus-visible:shadow-focus',
                      selected
                        ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_65%,transparent)] bg-cyan-soft shadow-[0_0_0_1px_color-mix(in_srgb,var(--tj-cyan-500)_35%,transparent)]'
                        : 'border-line-1 bg-bg-2/50 hover:border-line-2 hover:bg-bg-3/60',
                    )}
                  >
                    <ThemeCardPreview swatches={preset.swatches} />
                    <div className="flex items-start gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-body font-medium text-ink-1">{preset.name}</span>
                          <span className="font-mono text-[10px] tracking-[0.14em] text-ink-4">{preset.enName}</span>
                          <Tag tone={preset.mode === 'light' ? 'gold' : 'neutral'}>{preset.mode === 'light' ? '浅色' : '深色'}</Tag>
                          {preset.id === resolvedTheme ? <Tag tone="cyan">生效中</Tag> : null}
                        </div>
                        <p className="mt-1 text-caption text-cyan-400">{preset.tagline}</p>
                        <p className="mt-1.5 text-small leading-5 text-ink-3">{preset.description}</p>
                      </div>
                      <span
                        aria-hidden="true"
                        className={cn(
                          'mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border transition-colors',
                          selected ? 'border-cyan-500 bg-cyan-500 text-on-accent' : 'border-line-2 text-transparent',
                        )}
                      >
                        <Check size={12} />
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5" aria-hidden="true">
                      {preset.swatches.map((c, i) => (
                        <span
                          key={i}
                          className="h-4 w-4 rounded-sm border border-line-2"
                          style={{ backgroundColor: c }}
                          title={c}
                        />
                      ))}
                      <span className="ml-auto font-mono text-[10px] text-ink-4">{preset.themeColor}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </SectionCard>

          <SectionCard
            title="显示与动效"
            description="这些偏好通过 html[data-density|data-font-scale|data-reduce-motion] 作用于全站样式与动画。"
          >
            <div className="divide-y divide-line-1">
              <div className="flex flex-wrap items-center justify-between gap-3 pb-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-body font-medium text-ink-1">
                    <Monitor size={15} className="text-cyan-400" aria-hidden="true" />
                    跟随系统外观
                  </div>
                  <p className="mt-1 max-w-[62ch] text-small leading-5 text-ink-3">
                    开启后跟随操作系统浅色/深色偏好：系统浅色映射为「皓月霜白」，系统深色保留你选择的深色主题；手动点击上方主题会退出跟随。
                    当前系统偏好：{systemDark ? '深色' : '浅色'}。
                  </p>
                </div>
                <Switch
                  checked={prefs.followSystem}
                  onCheckedChange={setFollowSystem}
                  aria-label="跟随系统外观"
                  data-testid="appearance-follow-system"
                />
              </div>

              <div className="grid grid-cols-1 gap-4 py-4 lg:grid-cols-2">
                <div className="min-w-0">
                  <div className="mb-2 flex items-center gap-2 text-body font-medium text-ink-1">
                    <Gauge size={15} className="text-cyan-400" aria-hidden="true" />
                    界面密度
                  </div>
                  <div role="radiogroup" aria-label="界面密度" className="grid grid-cols-2 gap-2">
                    {DENSITY_OPTIONS.map((opt) => {
                      const active = prefs.density === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          onClick={() => setDensity(opt.id as DensityId)}
                          data-testid={`appearance-density-${opt.id}`}
                          className={cn(
                            'rounded-md border px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:shadow-focus',
                            active
                              ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] bg-cyan-soft'
                              : 'border-line-1 bg-bg-2/40 hover:border-line-2',
                          )}
                        >
                          <span className="flex items-center justify-between text-body font-medium text-ink-1">
                            {opt.label}
                            {active ? <Check size={13} className="text-cyan-400" aria-hidden="true" /> : null}
                          </span>
                          <span className="mt-1 block text-caption leading-5 text-ink-3">{opt.description}</span>
                        </button>
                      );
                    })}
                  </div>
                </div>
                <div className="min-w-0">
                  <div className="mb-2 flex items-center gap-2 text-body font-medium text-ink-1">
                    <Type size={15} className="text-cyan-400" aria-hidden="true" />
                    字号比例
                  </div>
                  <div role="radiogroup" aria-label="字号比例" className="grid grid-cols-3 gap-2">
                    {FONT_SCALE_OPTIONS.map((opt) => {
                      const active = prefs.fontScale === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          role="radio"
                          aria-checked={active}
                          onClick={() => setFontScale(opt.id as FontScaleId)}
                          data-testid={`appearance-font-${opt.id}`}
                          className={cn(
                            'rounded-md border px-3 py-2.5 text-left transition-colors focus-visible:outline-none focus-visible:shadow-focus',
                            active
                              ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_60%,transparent)] bg-cyan-soft'
                              : 'border-line-1 bg-bg-2/40 hover:border-line-2',
                          )}
                        >
                          <span className="flex items-center justify-between text-body font-medium text-ink-1">
                            {opt.label}
                            {active ? <Check size={13} className="text-cyan-400" aria-hidden="true" /> : null}
                          </span>
                          <span className="mt-1 block text-caption leading-4 text-ink-3">
                            {opt.id === 'small' ? '94%' : opt.id === 'standard' ? '100%' : '108%'}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                  <p className="mt-2 text-caption leading-5 text-ink-4">字号缩放仅影响文本尺寸 token（Tailwind text-* 类），间距与图表高度保持不变。</p>
                </div>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-4">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 text-body font-medium text-ink-1">
                    <Sparkles size={15} className="text-cyan-400" aria-hidden="true" />
                    减少动效
                  </div>
                  <p className="mt-1 max-w-[62ch] text-small leading-5 text-ink-3">
                    关闭过渡、脉冲与滚动动画，适合弱视、晕动敏感或低性能终端。
                    {systemReduceMotion ? ' 系统已开启「减少动态效果」，将始终生效。' : ''}
                    当前生效：{effectiveReduceMotion ? '已减少动效' : '完整动效'}。
                  </p>
                </div>
                <Switch
                  checked={prefs.reduceMotion}
                  onCheckedChange={setReduceMotion}
                  aria-label="减少动效"
                  data-testid="appearance-reduce-motion"
                />
              </div>
            </div>
          </SectionCard>

          <SectionCard title="当前外观状态" description="偏好解析与持久化信息，便于排查「为什么是这个主题」。">
            <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-body sm:grid-cols-2 lg:grid-cols-3">
              {[
                ['生效主题', `${current.name} · ${current.enName}`],
                ['主题模式', mode === 'light' ? '浅色（light）' : '深色（dark）'],
                ['外观策略', prefs.followSystem ? '跟随系统（auto）' : `手动指定（${prefs.preset}）`],
                ['界面密度', prefs.density === 'compact' ? '紧凑（compact）' : '舒适（comfortable）'],
                ['字号比例', prefs.fontScale === 'small' ? '小 · 94%' : prefs.fontScale === 'large' ? '大 · 108%' : '标准 · 100%'],
                ['系统偏好', `${systemDark ? '深色' : '浅色'} / ${systemReduceMotion ? '减少动效' : '完整动效'}`],
              ].map(([label, value]) => (
                <div key={label} className="min-w-0">
                  <dt className="text-caption text-ink-4">{label}</dt>
                  <dd className="mt-0.5 truncate text-ink-1" title={value}>{value}</dd>
                </div>
              ))}
            </dl>
            <div className="mt-4 rounded-md border border-line-1 bg-bg-2/40 px-3 py-2 text-caption leading-5 text-ink-3">
              偏好保存在 localStorage 键 <code className="font-mono text-cyan-400">tj.ui.appearance</code>；
              首屏由同源脚本 <code className="font-mono text-cyan-400">/theme-init.js</code> 预应用以防闪烁（符合 CSP script-src 'self'，不依赖任何外网/CDN）。
              外观偏好为浏览器本地设置，不写入服务端，也不会同步到其它设备。
            </div>
          </SectionCard>
        </div>

        {/* ── 实时预览 ─────────────────────────────────────────── */}
        <aside className="min-w-0 xl:sticky xl:top-[72px] xl:self-start">
          <SectionCard
            title="实时预览"
            description="示意多种组件在当前主题下的渲染效果；无需保存，切换即预览。"
            actions={<Tag tone="cyan">{current.name}</Tag>}
            bodyClassName="space-y-3"
          >
            <div
              data-testid="appearance-preview"
              className="overflow-hidden rounded-lg border border-line-2 bg-bg-1 shadow-overlay"
            >
              <div className="flex items-center justify-between gap-2 border-b border-line-1 bg-bg-2/70 px-3 py-2.5">
                <div className="flex items-center gap-2">
                  <span className="flex h-6 w-6 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-gold-soft font-display text-small text-gold-500">溯</span>
                  <span className="font-display text-body tracking-[0.12em] text-ink-1">溯澜 <span className="font-mono text-[10px] text-gold-500">NDR</span></span>
                </div>
                <span className="inline-flex items-center gap-1 text-caption text-ok">
                  <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden="true" /> 实时
                </span>
              </div>
              <div className="space-y-3 p-3">
                <div className="grid grid-cols-3 gap-2">
                  <div className="rounded-md border border-line-1 bg-bg-2/60 p-2.5">
                    <div className="text-caption text-ink-3">告警总数</div>
                    <div className="tj-nums mt-0.5 font-mono text-h2 leading-none text-ink-1">21</div>
                  </div>
                  <div className="rounded-md border border-line-1 bg-bg-2/60 p-2.5">
                    <div className="text-caption text-ink-3">活跃事件</div>
                    <div className="tj-nums mt-0.5 font-mono text-h2 leading-none text-cinnabar-500">1</div>
                  </div>
                  <div className="rounded-md border border-line-1 bg-bg-2/60 p-2.5">
                    <div className="text-caption text-ink-3">风险资产</div>
                    <div className="tj-nums mt-0.5 font-mono text-h2 leading-none text-gold-500">1<span className="text-small text-ink-4">/14</span></div>
                  </div>
                </div>
                <div className="space-y-1.5 rounded-md border border-line-1 bg-bg-2/40 p-2.5">
                  <div className="flex items-center justify-between text-caption text-ink-3">
                    <span>流量趋势（示意）</span>
                    <span className="font-mono text-cyan-400">24H</span>
                  </div>
                  <div className="flex h-12 items-end gap-1" aria-hidden="true">
                    {[30, 48, 40, 62, 54, 78, 66, 90, 58, 70, 46, 84, 64, 72, 52, 76].map((h, i) => (
                      <span
                        key={i}
                        className={cn('flex-1 rounded-t-[2px]', i === 7 ? 'bg-cinnabar-500' : 'bg-cyan-500')}
                        style={{ height: `${h}%`, opacity: i === 7 ? 0.85 : 0.55 }}
                      />
                    ))}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Tag tone="cinnabar">严重</Tag>
                  <Tag tone="orange">高</Tag>
                  <Tag tone="gold">中</Tag>
                  <Tag tone="blue">低</Tag>
                  <Tag tone="ok">正常</Tag>
                  <Tag tone="neutral">信息</Tag>
                </div>
                <div className="space-y-1.5">
                  <div className="flex items-center gap-2 text-caption text-ink-3">
                    <span>高</span>
                    <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-bg-4">
                      <span className="block h-full w-[81%] rounded-full bg-cyan-500" />
                    </span>
                    <span className="tj-nums w-8 text-right font-mono text-ink-2">81%</span>
                  </div>
                  <div className="flex items-center gap-2 text-caption text-ink-3">
                    <span>告</span>
                    <span className="h-1.5 flex-1 overflow-hidden rounded-full bg-bg-4">
                      <span className="block h-full w-[24%] rounded-full bg-cinnabar-500" />
                    </span>
                    <span className="tj-nums w-8 text-right font-mono text-ink-2">24%</span>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="sm" variant="primary">主要操作</Button>
                  <Button size="sm" variant="secondary">次要操作</Button>
                  <Button size="sm" variant="outline-danger">隔离主机</Button>
                </div>
                <div className="rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_30%,transparent)] bg-cyan-soft px-2.5 py-2 text-caption leading-5 text-ink-2">
                  <p className="font-medium text-ink-1">正文与提示示例</p>
                  <p className="mt-0.5">观流量之镜，断威胁之链。当前主题下文本层级、描边与底色应保持足够对比度。</p>
                </div>
              </div>
            </div>
            <p className="flex items-start gap-1.5 text-caption leading-5 text-ink-4">
              <ScanEye size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
              登录页、控制台与四块态势大屏共用同一份外观偏好；已打开的图表会即时重绘为当前主题配色。
            </p>
            <p className="flex items-start gap-1.5 text-caption leading-5 text-ink-4">
              <Contrast size={13} className="mt-0.5 shrink-0" aria-hidden="true" />
              顶栏调色盘按钮可随时快速切换；键盘可用 Tab 聚焦主题卡片并用方向键切换。
            </p>
          </SectionCard>
        </aside>
      </div>
    </div>
  );
}

export default AccountAppearancePage;

