import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  APPEARANCE_STORAGE_KEY,
  DEFAULT_APPEARANCE,
  THEME_PRESETS,
  applyAppearance,
  getThemePreset,
  isEffectiveReducedMotion,
  isThemeId,
  parseAppearance,
  readAppearance,
  resolveThemeId,
  writeAppearance,
} from './appearance';
import { initAppearance, useAppearanceStore } from '@/stores/appearance';

type Listener = () => void;
const mediaState = { dark: true, reduce: false, listeners: new Map<string, Set<Listener>>() };

function installMatchMedia() {
  mediaState.listeners.clear();
  window.matchMedia = ((query: string) => {
    const getMatches = () => {
      if (query.includes('prefers-color-scheme: dark')) return mediaState.dark;
      if (query.includes('prefers-reduced-motion: reduce')) return mediaState.reduce;
      return false;
    };
    const mql = {
      get matches() {
        return getMatches();
      },
      media: query,
      onchange: null,
      addListener: (cb: Listener) => {
        if (!mediaState.listeners.has(query)) mediaState.listeners.set(query, new Set());
        mediaState.listeners.get(query)!.add(cb);
      },
      removeListener: (cb: Listener) => {
        mediaState.listeners.get(query)?.delete(cb);
      },
      addEventListener: (_event: string, cb: Listener) => {
        if (!mediaState.listeners.has(query)) mediaState.listeners.set(query, new Set());
        mediaState.listeners.get(query)!.add(cb);
      },
      removeEventListener: (_event: string, cb: Listener) => {
        mediaState.listeners.get(query)?.delete(cb);
      },
      dispatchEvent: () => true,
    };
    return mql as unknown as MediaQueryList;
  }) as unknown as typeof window.matchMedia;
}

function fireMedia(query: string) {
  for (const cb of [...(mediaState.listeners.get(query) ?? [])]) cb();
}

function resetStore(preset: (typeof THEME_PRESETS)[number]['id'] = 'xuanqing') {
  localStorage.removeItem(APPEARANCE_STORAGE_KEY);
  writeAppearance({ ...DEFAULT_APPEARANCE, preset });
  const cleanup = initAppearance();
  cleanup();
  applyAppearance({ ...DEFAULT_APPEARANCE, preset }, { transition: false });
  useAppearanceStore.setState({
    prefs: { ...DEFAULT_APPEARANCE, preset },
    resolvedTheme: preset,
    mode: 'dark',
    themeVersion: 0,
    effectiveReduceMotion: false,
  });
}

beforeEach(() => {
  mediaState.dark = true;
  mediaState.reduce = false;
  installMatchMedia();
  resetStore();
});

afterEach(() => {
  const cleanup = initAppearance();
  cleanup();
  vi.restoreAllMocks();
});

describe('主题预设定义', () => {
  it('提供 4 套差异化风格：默认玄青 + 浅色皓月 + 鎏金玄夜 + 青岚碧影', () => {
    expect(THEME_PRESETS).toHaveLength(4);
    expect(THEME_PRESETS.map((p) => p.id)).toEqual(['xuanqing', 'haoyue', 'liujin', 'qinglan']);
    expect(new Set(THEME_PRESETS.map((p) => p.id)).size).toBe(4);
    expect(new Set(THEME_PRESETS.map((p) => p.name)).size).toBe(4);
    expect(THEME_PRESETS.filter((p) => p.mode === 'light').map((p) => p.id)).toEqual(['haoyue']);
    expect(THEME_PRESETS.map((p) => p.mode)).toEqual(['dark', 'light', 'dark', 'dark']);
    for (const p of THEME_PRESETS) {
      expect(p.swatches).toHaveLength(4);
      expect(p.description.length).toBeGreaterThan(8);
      expect(p.themeColor).toMatch(/^#[0-9a-f]{6}$/i);
    }
    // 三套深色主题的基底与强调色需彼此不同，不能是简单换名
    const darkBgs = THEME_PRESETS.filter((p) => p.mode === 'dark').map((p) => p.swatches[0]);
    expect(new Set(darkBgs).size).toBe(3);
  });

  it('isThemeId 与 getThemePreset 对未知值安全回退', () => {
    expect(isThemeId('haoyue')).toBe(true);
    expect(isThemeId('solarized')).toBe(false);
    expect(isThemeId(null)).toBe(false);
    expect(getThemePreset('xuanqing').name).toBe('玄青曜黑');
    expect(getThemePreset('unknown' as never).id).toBe('xuanqing');
  });
});

describe('偏好解析与持久化', () => {
  it('非法值逐项回退默认，不污染其它合法字段', () => {
    expect(parseAppearance(null)).toEqual(DEFAULT_APPEARANCE);
    expect(parseAppearance('not-json{')).toEqual(DEFAULT_APPEARANCE);
    const parsed = parseAppearance({
      preset: 'liujin',
      followSystem: 'yes',
      density: 'ultra',
      fontScale: 'large',
      reduceMotion: 1,
    });
    expect(parsed).toEqual({
      preset: 'liujin',
      followSystem: false,
      density: 'comfortable',
      fontScale: 'large',
      reduceMotion: false,
    });
    expect(parseAppearance('{"preset":"qinglan","density":"compact","reduceMotion":true}')).toEqual({
      preset: 'qinglan',
      followSystem: false,
      density: 'compact',
      fontScale: 'standard',
      reduceMotion: true,
    });
  });

  it('writeAppearance/readAppearance 使用 tj.ui.appearance 键往返读写', () => {
    writeAppearance({ ...DEFAULT_APPEARANCE, preset: 'qinglan', density: 'compact' });
    expect(localStorage.getItem(APPEARANCE_STORAGE_KEY)).toContain('qinglan');
    expect(readAppearance()).toMatchObject({ preset: 'qinglan', density: 'compact' });
    localStorage.setItem(APPEARANCE_STORAGE_KEY, '{broken');
    expect(readAppearance()).toEqual(DEFAULT_APPEARANCE);
  });
});

describe('主题解析（跟随系统 auto）', () => {
  it('手动模式严格使用预设', () => {
    expect(resolveThemeId('liujin', false, true)).toBe('liujin');
    expect(resolveThemeId('liujin', false, false)).toBe('liujin');
    expect(resolveThemeId('haoyue', false, false)).toBe('haoyue');
  });

  it('跟随系统：浅色固定映射皓月，深色保留用户深色主题或回退玄青', () => {
    expect(resolveThemeId('liujin', true, false)).toBe('haoyue');
    expect(resolveThemeId('xuanqing', true, false)).toBe('haoyue');
    expect(resolveThemeId('liujin', true, true)).toBe('liujin');
    expect(resolveThemeId('qinglan', true, true)).toBe('qinglan');
    expect(resolveThemeId('haoyue', true, true)).toBe('xuanqing');
  });
});

describe('applyAppearance 写入 DOM 与 meta', () => {
  it('写入 data-theme/density/font-scale/reduce-motion 与主题色', () => {
    for (const [name, content] of [['theme-color', '#070c15'], ['color-scheme', 'dark']]) {
      const meta = document.createElement('meta');
      meta.setAttribute('name', name);
      meta.setAttribute('content', content);
      document.head.appendChild(meta);
    }
    const applied = applyAppearance({
      preset: 'haoyue',
      followSystem: false,
      density: 'compact',
      fontScale: 'large',
      reduceMotion: false,
    });
    const root = document.documentElement;
    expect(applied.themeId).toBe('haoyue');
    expect(applied.mode).toBe('light');
    expect(root.dataset.theme).toBe('haoyue');
    expect(root.dataset.themePreset).toBe('haoyue');
    expect(root.dataset.themeAppearance).toBe('manual');
    expect(root.dataset.themeMode).toBe('light');
    expect(root.dataset.density).toBe('compact');
    expect(root.dataset.fontScale).toBe('large');
    expect(root.dataset.reduceMotion).toBe('false');
    expect(root.classList.contains('light')).toBe(true);
    expect(root.classList.contains('dark')).toBe(false);
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute('content')).toBe('#eef2f7');
  });

  it('跟随系统与减少动效写入 auto/true 标记', () => {
    mediaState.dark = false;
    const applied = applyAppearance({
      preset: 'qinglan',
      followSystem: true,
      density: 'comfortable',
      fontScale: 'standard',
      reduceMotion: true,
    });
    const root = document.documentElement;
    expect(applied.themeId).toBe('haoyue');
    expect(applied.effectiveReduceMotion).toBe(true);
    expect(root.dataset.themePreset).toBe('qinglan');
    expect(root.dataset.themeAppearance).toBe('auto');
    expect(root.dataset.reduceMotion).toBe('true');
    expect(isEffectiveReducedMotion({ ...DEFAULT_APPEARANCE, reduceMotion: false })).toBe(false);
    mediaState.reduce = true;
    expect(isEffectiveReducedMotion({ ...DEFAULT_APPEARANCE, reduceMotion: false })).toBe(true);
  });
});

describe('外观 store：切换、持久化与主题版本', () => {
  it('setPreset 立即生效、写入 localStorage、退出跟随系统并递增 themeVersion', () => {
    const before = useAppearanceStore.getState().themeVersion;
    useAppearanceStore.getState().setPreset('liujin');
    const state = useAppearanceStore.getState();
    expect(state.prefs.preset).toBe('liujin');
    expect(state.prefs.followSystem).toBe(false);
    expect(state.resolvedTheme).toBe('liujin');
    expect(state.themeVersion).toBe(before + 1);
    expect(document.documentElement.dataset.theme).toBe('liujin');
    expect(JSON.parse(localStorage.getItem(APPEARANCE_STORAGE_KEY) || '{}').preset).toBe('liujin');
  });

  it('重复选择同一主题不递增版本；密度/字号变化会递增版本', () => {
    useAppearanceStore.getState().setPreset('qinglan');
    const v1 = useAppearanceStore.getState().themeVersion;
    useAppearanceStore.getState().setPreset('qinglan');
    expect(useAppearanceStore.getState().themeVersion).toBe(v1);
    useAppearanceStore.getState().setDensity('compact');
    expect(useAppearanceStore.getState().themeVersion).toBe(v1 + 1);
    expect(document.documentElement.dataset.density).toBe('compact');
    useAppearanceStore.getState().setFontScale('small');
    expect(useAppearanceStore.getState().themeVersion).toBe(v1 + 2);
    expect(document.documentElement.dataset.fontScale).toBe('small');
  });

  it('resetAppearance 恢复默认玄青与密度字号动效', () => {
    useAppearanceStore.getState().setPreset('haoyue');
    useAppearanceStore.getState().setDensity('compact');
    useAppearanceStore.getState().setFontScale('large');
    useAppearanceStore.getState().setReduceMotion(true);
    useAppearanceStore.getState().resetAppearance();
    const state = useAppearanceStore.getState();
    expect(state.prefs).toEqual(DEFAULT_APPEARANCE);
    expect(state.resolvedTheme).toBe('xuanqing');
    expect(document.documentElement.dataset.density).toBe('comfortable');
  });
});

describe('initAppearance：系统偏好与跨标签 storage 同步', () => {
  it('storage 事件同步其它标签的主题/密度/字号/减少动效', () => {
    const cleanup = initAppearance();
    const payload = JSON.stringify({
      preset: 'haoyue',
      followSystem: false,
      density: 'compact',
      fontScale: 'large',
      reduceMotion: true,
    });
    localStorage.setItem(APPEARANCE_STORAGE_KEY, payload);
    window.dispatchEvent(new StorageEvent('storage', { key: APPEARANCE_STORAGE_KEY, newValue: payload }));
    const state = useAppearanceStore.getState();
    expect(state.prefs).toMatchObject({ preset: 'haoyue', density: 'compact', fontScale: 'large', reduceMotion: true });
    expect(state.resolvedTheme).toBe('haoyue');
    expect(document.documentElement.dataset.theme).toBe('haoyue');
    expect(document.documentElement.dataset.reduceMotion).toBe('true');
    cleanup();
    // cleanup 后不再响应
    const other = JSON.stringify({ ...DEFAULT_APPEARANCE, preset: 'qinglan' });
    window.dispatchEvent(new StorageEvent('storage', { key: APPEARANCE_STORAGE_KEY, newValue: other }));
    expect(useAppearanceStore.getState().prefs.preset).toBe('haoyue');
  });

  it('其它 key 的 storage 事件被忽略', () => {
    initAppearance();
    const payload = JSON.stringify({ ...DEFAULT_APPEARANCE, preset: 'liujin' });
    window.dispatchEvent(new StorageEvent('storage', { key: 'tj.other', newValue: payload }));
    expect(useAppearanceStore.getState().prefs.preset).toBe('xuanqing');
  });

  it('跟随系统时响应 prefers-color-scheme 变化；减少动效响应 prefers-reduced-motion', () => {
    const cleanup = initAppearance();
    useAppearanceStore.getState().setPreset('liujin');
    useAppearanceStore.getState().setFollowSystem(true);
    expect(useAppearanceStore.getState().resolvedTheme).toBe('liujin');
    mediaState.dark = false;
    fireMedia('(prefers-color-scheme: dark)');
    expect(useAppearanceStore.getState().resolvedTheme).toBe('haoyue');
    expect(useAppearanceStore.getState().mode).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('haoyue');
    mediaState.dark = true;
    fireMedia('(prefers-color-scheme: dark)');
    expect(useAppearanceStore.getState().resolvedTheme).toBe('liujin');
    expect(document.documentElement.dataset.theme).toBe('liujin');
    expect(useAppearanceStore.getState().effectiveReduceMotion).toBe(false);
    mediaState.reduce = true;
    fireMedia('(prefers-reduced-motion: reduce)');
    expect(useAppearanceStore.getState().effectiveReduceMotion).toBe(true);
    expect(document.documentElement.dataset.reduceMotion).toBe('true');
    cleanup();
  });
});

