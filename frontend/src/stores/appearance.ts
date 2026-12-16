import { create } from 'zustand';
import {
  APPEARANCE_STORAGE_KEY,
  DEFAULT_APPEARANCE,
  applyAppearance,
  getThemePreset,
  isEffectiveReducedMotion,
  parseAppearance,
  readAppearance,
  resolveThemeId,
  systemPrefersDark,
  systemPrefersReducedMotion,
  writeAppearance,
  type AppearancePrefs,
  type DensityId,
  type FontScaleId,
  type ThemeId,
} from '@/lib/appearance';

interface AppearanceState {
  prefs: AppearancePrefs;
  systemDark: boolean;
  systemReduceMotion: boolean;
  /** 解析后的主题（跟随系统时可能与 preset 不同） */
  resolvedTheme: ThemeId;
  mode: 'dark' | 'light';
  effectiveReduceMotion: boolean;
  /** 每次外观生效递增，图表订阅后重取 CSS 变量并重设 option */
  themeVersion: number;
  setPreset: (id: ThemeId) => void;
  setFollowSystem: (v: boolean) => void;
  setDensity: (v: DensityId) => void;
  setFontScale: (v: FontScaleId) => void;
  setReduceMotion: (v: boolean) => void;
  resetAppearance: () => void;
  syncFromStorage: (raw: string | null) => void;
}

function snapshot() {
  const prefs = readAppearance();
  const systemDark = systemPrefersDark();
  const systemReduceMotion = systemPrefersReducedMotion();
  const resolvedTheme = resolveThemeId(prefs.preset, prefs.followSystem, systemDark);
  const mode = getThemePreset(resolvedTheme).mode;
  return {
    prefs,
    systemDark,
    systemReduceMotion,
    resolvedTheme,
    mode,
    effectiveReduceMotion: prefs.reduceMotion || systemReduceMotion,
  };
}

const initial = snapshot();

/** 把偏好应用至 DOM 并刷新 store（不写 localStorage）。 */
function commit(prefs: AppearancePrefs, transition: boolean): void {
  const prefersDark = systemPrefersDark();
  const systemReduce = systemPrefersReducedMotion();
  const applied = applyAppearance(prefs, { transition });
  const state = useAppearanceStore.getState();
  const changed =
    applied.themeId !== state.resolvedTheme ||
    applied.mode !== state.mode ||
    applied.effectiveReduceMotion !== state.effectiveReduceMotion ||
    prefs.density !== state.prefs.density ||
    prefs.fontScale !== state.prefs.fontScale;
  useAppearanceStore.setState({
    prefs,
    systemDark: prefersDark,
    systemReduceMotion: systemReduce,
    resolvedTheme: applied.themeId,
    mode: applied.mode,
    effectiveReduceMotion: applied.effectiveReduceMotion,
    themeVersion: changed ? state.themeVersion + 1 : state.themeVersion,
  });
}

function samePrefs(a: AppearancePrefs, b: AppearancePrefs): boolean {
  return (
    a.preset === b.preset &&
    a.followSystem === b.followSystem &&
    a.density === b.density &&
    a.fontScale === b.fontScale &&
    a.reduceMotion === b.reduceMotion
  );
}

function updatePrefs(patch: Partial<AppearancePrefs>): void {
  const current = useAppearanceStore.getState().prefs;
  const next = parseAppearance({ ...current, ...patch });
  if (samePrefs(current, next)) return;
  writeAppearance(next);
  commit(next, true);
}

export const useAppearanceStore = create<AppearanceState>((set, get) => ({
  ...initial,
  themeVersion: 0,
  setPreset: (id) => {
    // 手动选择具体主题即退出"跟随系统"，避免选择无反馈
    updatePrefs({ preset: id, followSystem: false });
  },
  setFollowSystem: (v) => updatePrefs({ followSystem: v }),
  setDensity: (v) => updatePrefs({ density: v }),
  setFontScale: (v) => updatePrefs({ fontScale: v }),
  setReduceMotion: (v) => updatePrefs({ reduceMotion: v }),
  resetAppearance: () => {
    writeAppearance({ ...DEFAULT_APPEARANCE });
    commit({ ...DEFAULT_APPEARANCE }, true);
  },
  syncFromStorage: (raw) => {
    const next = parseAppearance(raw);
    const current = get().prefs;
    if (samePrefs(current, next)) {
      // 主题解析仍可能受系统偏好影响，重新应用一次保证 DOM 一致
      commit(next, false);
      return;
    }
    commit(next, true);
  },
}));

let listenerCleanup: (() => void) | null = null;

function bindMedia(query: string, onChange: () => void): () => void {
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return () => undefined;
  let mql: MediaQueryList;
  try {
    mql = window.matchMedia(query);
  } catch {
    return () => undefined;
  }
  if (typeof mql.addEventListener === 'function') {
    mql.addEventListener('change', onChange);
    return () => mql.removeEventListener('change', onChange);
  }
  // 旧版 Safari/测试桩
  const legacy = mql as MediaQueryList & { addListener?: (cb: () => void) => void; removeListener?: (cb: () => void) => void };
  if (typeof legacy.addListener === 'function') {
    legacy.addListener(onChange);
    return () => legacy.removeListener?.(onChange);
  }
  return () => undefined;
}

/**
 * 应用启动时调用：读取偏好、应用 DOM 标记、监听系统主题/减少动效与跨标签 storage 事件。
 * 幂等；返回清理函数（测试用）。
 */
export function initAppearance(): () => void {
  const current = snapshot();
  applyAppearance(current.prefs, { transition: false });
  useAppearanceStore.setState({
    prefs: current.prefs,
    systemDark: current.systemDark,
    systemReduceMotion: current.systemReduceMotion,
    resolvedTheme: current.resolvedTheme,
    mode: current.mode,
    effectiveReduceMotion: current.effectiveReduceMotion,
  });

  if (listenerCleanup) return listenerCleanup;

  const offDark = bindMedia('(prefers-color-scheme: dark)', () => {
    const prefs = useAppearanceStore.getState().prefs;
    commit(prefs, true);
  });
  const offReduce = bindMedia('(prefers-reduced-motion: reduce)', () => {
    const prefs = useAppearanceStore.getState().prefs;
    commit(prefs, false);
  });
  const onStorage = (e: StorageEvent) => {
    if (e.key !== null && e.key !== APPEARANCE_STORAGE_KEY) return;
    useAppearanceStore.getState().syncFromStorage(e.newValue);
  };
  window.addEventListener('storage', onStorage);

  listenerCleanup = () => {
    offDark();
    offReduce();
    window.removeEventListener('storage', onStorage);
    listenerCleanup = null;
  };
  return listenerCleanup;
}

/** 当前是否应禁用动画（偏好或系统减少动效任意一项开启）。 */
export function prefersReducedMotionNow(): boolean {
  if (typeof document !== 'undefined' && document.documentElement.dataset.reduceMotion === 'true') return true;
  const prefs = useAppearanceStore.getState().prefs;
  return isEffectiveReducedMotion(prefs);
}
