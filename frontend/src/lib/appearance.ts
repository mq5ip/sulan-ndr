// 多主题外观偏好：预设解析、持久化、DOM 应用与跨标签/系统偏好监听。
// 唯一颜色源在 src/styles/tokens.css；本模块只负责选择与标记。
import { readStorage, writeStorage } from '@/lib/storage';

export type ThemeId = 'xuanqing' | 'haoyue' | 'liujin' | 'qinglan';
export type DensityId = 'comfortable' | 'compact';
export type FontScaleId = 'small' | 'standard' | 'large';

export interface ThemePreset {
  id: ThemeId;
  name: string;
  enName: string;
  description: string;
  mode: 'dark' | 'light';
  /** 预览色板：基底 / 主强调 / 次强调 / 告警 */
  swatches: [string, string, string, string];
  /** 浏览器地址栏/顶栏主题色 */
  themeColor: string;
  tagline: string;
}

export const THEME_PRESETS: readonly ThemePreset[] = [
  {
    id: 'xuanqing',
    name: '玄青曜黑',
    enName: 'XUANQING',
    description: '墨蓝玄夜为底，天青与鎏金描线，东方赛博指挥台默认风格。',
    mode: 'dark',
    swatches: ['#070c15', '#2fb6d9', '#d6b468', '#e0503c'],
    themeColor: '#070c15',
    tagline: '墨蓝玄夜 · 天青鎏金',
  },
  {
    id: 'haoyue',
    name: '皓月霜白',
    enName: 'HAOYUE',
    description: '霜白纸面与深青墨线，适合明亮环境、打印审阅与长时间值守。',
    mode: 'light',
    swatches: ['#eef2f7', '#0b7695', '#916417', '#c23b2b'],
    themeColor: '#eef2f7',
    tagline: '霜白纸面 · 深青墨线',
  },
  {
    id: 'liujin',
    name: '鎏金玄夜',
    enName: 'LIUJIN',
    description: '乌金底色配琥珀鎏金高光，暖调厚重，突出告警与关键指标。',
    mode: 'dark',
    swatches: ['#0a0805', '#dba63e', '#f2d58f', '#d9573c'],
    themeColor: '#0a0805',
    tagline: '乌金玄底 · 琥珀流光',
  },
  {
    id: 'qinglan',
    name: '青岚碧影',
    enName: 'QINGLAN',
    description: '冷翠碧潭底色与青玉高光，清冷通透，适合全天候态势大屏。',
    mode: 'dark',
    swatches: ['#04110f', '#3ec6a8', '#d8c37e', '#e0604c'],
    themeColor: '#04110f',
    tagline: '碧潭玄底 · 青玉凝光',
  },
] as const;

export const DEFAULT_THEME_ID: ThemeId = 'xuanqing';
export const APPEARANCE_STORAGE_KEY = 'tj.ui.appearance';
export const APPEARANCE_STORAGE_BASE = 'ui.appearance';

export const DENSITY_OPTIONS: readonly { id: DensityId; label: string; description: string }[] = [
  { id: 'comfortable', label: '舒适', description: '默认间距与留白，适合大屏与常规显示器。' },
  { id: 'compact', label: '紧凑', description: '整体间距收紧约 12%，同屏可展示更多信息。' },
];

export const FONT_SCALE_OPTIONS: readonly { id: FontScaleId; label: string; description: string }[] = [
  { id: 'small', label: '小', description: '字号缩小至 94%，适合信息密集的运维视图。' },
  { id: 'standard', label: '标准', description: '默认字号，正文 13px。' },
  { id: 'large', label: '大', description: '字号放大至 108%，适合远距离或弱视环境。' },
];

export interface AppearancePrefs {
  preset: ThemeId;
  followSystem: boolean;
  density: DensityId;
  fontScale: FontScaleId;
  reduceMotion: boolean;
}

export const DEFAULT_APPEARANCE: AppearancePrefs = {
  preset: DEFAULT_THEME_ID,
  followSystem: false,
  density: 'comfortable',
  fontScale: 'standard',
  reduceMotion: false,
};

const THEME_IDS: readonly string[] = THEME_PRESETS.map((p) => p.id);
const DENSITY_IDS: readonly string[] = DENSITY_OPTIONS.map((d) => d.id);
const FONT_SCALE_IDS: readonly string[] = FONT_SCALE_OPTIONS.map((f) => f.id);

export function isThemeId(value: unknown): value is ThemeId {
  return typeof value === 'string' && THEME_IDS.includes(value);
}

export function getThemePreset(id: ThemeId): ThemePreset {
  return THEME_PRESETS.find((p) => p.id === id) ?? THEME_PRESETS[0];
}

/** 逐项校验并回退默认值：非法字段不污染其它合法字段。 */
export function parseAppearance(raw: unknown): AppearancePrefs {
  let source: unknown = raw;
  if (typeof source === 'string') {
    try {
      source = JSON.parse(source);
    } catch {
      source = null;
    }
  }
  if (!source || typeof source !== 'object' || Array.isArray(source)) {
    return { ...DEFAULT_APPEARANCE };
  }
  const r = source as Record<string, unknown>;
  return {
    preset: isThemeId(r.preset) ? r.preset : DEFAULT_APPEARANCE.preset,
    followSystem: typeof r.followSystem === 'boolean' ? r.followSystem : DEFAULT_APPEARANCE.followSystem,
    density: typeof r.density === 'string' && DENSITY_IDS.includes(r.density)
      ? (r.density as DensityId)
      : DEFAULT_APPEARANCE.density,
    fontScale: typeof r.fontScale === 'string' && FONT_SCALE_IDS.includes(r.fontScale)
      ? (r.fontScale as FontScaleId)
      : DEFAULT_APPEARANCE.fontScale,
    reduceMotion: typeof r.reduceMotion === 'boolean' ? r.reduceMotion : DEFAULT_APPEARANCE.reduceMotion,
  };
}

export function readAppearance(): AppearancePrefs {
  return parseAppearance(readStorage<unknown>(APPEARANCE_STORAGE_BASE, null));
}

export function writeAppearance(prefs: AppearancePrefs): void {
  writeStorage(APPEARANCE_STORAGE_BASE, prefs);
}

/** 跟随系统：系统浅色固定映射到皓月霜白；系统深色时保留用户选择的深色主题。 */
export function resolveThemeId(
  preset: ThemeId,
  followSystem: boolean,
  prefersDark: boolean,
): ThemeId {
  if (!followSystem) return preset;
  if (!prefersDark) return 'haoyue';
  return preset === 'haoyue' ? DEFAULT_THEME_ID : preset;
}

export function systemPrefersDark(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return true;
  try {
    return window.matchMedia('(prefers-color-scheme: dark)').matches;
  } catch {
    return true;
  }
}

export function systemPrefersReducedMotion(): boolean {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return false;
  try {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  } catch {
    return false;
  }
}

export interface AppliedAppearance {
  prefs: AppearancePrefs;
  themeId: ThemeId;
  mode: 'dark' | 'light';
  effectiveReduceMotion: boolean;
}

export function isEffectiveReducedMotion(prefs: AppearancePrefs): boolean {
  return prefs.reduceMotion || systemPrefersReducedMotion();
}

let transitionTimer: number | null = null;

/** 把偏好写入 <html> 属性与 meta；不写 localStorage。 */
export function applyAppearance(prefs: AppearancePrefs, opts: { transition?: boolean } = {}): AppliedAppearance {
  const prefersDark = systemPrefersDark();
  const themeId = resolveThemeId(prefs.preset, prefs.followSystem, prefersDark);
  const preset = getThemePreset(themeId);
  const effectiveReduceMotion = isEffectiveReducedMotion(prefs);
  if (typeof document === 'undefined') {
    return { prefs, themeId, mode: preset.mode, effectiveReduceMotion };
  }
  const root = document.documentElement;
  const previousTheme = root.dataset.theme;
  root.dataset.theme = themeId;
  root.dataset.themePreset = prefs.preset;
  root.dataset.themeAppearance = prefs.followSystem ? 'auto' : 'manual';
  root.dataset.themeMode = preset.mode;
  root.dataset.density = prefs.density;
  root.dataset.fontScale = prefs.fontScale;
  root.dataset.reduceMotion = effectiveReduceMotion ? 'true' : 'false';
  root.style.colorScheme = preset.mode;
  root.classList.toggle('dark', preset.mode === 'dark');
  root.classList.toggle('light', preset.mode === 'light');

  const metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', preset.themeColor);
  const metaScheme = document.querySelector('meta[name="color-scheme"]');
  if (metaScheme) metaScheme.setAttribute('content', preset.mode);

  if (opts.transition && previousTheme && previousTheme !== themeId && !effectiveReduceMotion) {
    root.classList.add('tj-theme-switching');
    if (transitionTimer !== null) window.clearTimeout(transitionTimer);
    transitionTimer = window.setTimeout(() => {
      root.classList.remove('tj-theme-switching');
      transitionTimer = null;
    }, 280);
  }
  return { prefs, themeId, mode: preset.mode, effectiveReduceMotion };
}
