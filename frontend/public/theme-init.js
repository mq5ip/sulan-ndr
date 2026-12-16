/* 溯澜 NDR 主题预加载：同源外部脚本（CSP script-src 'self' 合规，无外网/CDN）。
 * 在首屏渲染前同步读取 localStorage 并设置 <html data-theme>，避免浅色/其它主题闪烁。
 * 规则必须与 src/lib/appearance.ts 保持一致；非法值逐项回退默认。 */
(function () {
  var KEY = 'tj.ui.appearance';
  var DEFAULTS = {
    preset: 'xuanqing',
    followSystem: false,
    density: 'comfortable',
    fontScale: 'standard',
    reduceMotion: false,
  };
  var THEMES = {
    xuanqing: { mode: 'dark', themeColor: '#070c15' },
    haoyue: { mode: 'light', themeColor: '#eef2f7' },
    liujin: { mode: 'dark', themeColor: '#0a0805' },
    qinglan: { mode: 'dark', themeColor: '#04110f' },
  };
  var DENSITIES = ['comfortable', 'compact'];
  var SCALES = ['small', 'standard', 'large'];

  function readPrefs() {
    var prefs = {
      preset: DEFAULTS.preset,
      followSystem: DEFAULTS.followSystem,
      density: DEFAULTS.density,
      fontScale: DEFAULTS.fontScale,
      reduceMotion: DEFAULTS.reduceMotion,
    };
    try {
      var raw = window.localStorage.getItem(KEY);
      if (!raw) return prefs;
      var data = JSON.parse(raw);
      if (!data || typeof data !== 'object' || Array.isArray(data)) return prefs;
      if (typeof data.preset === 'string' && Object.prototype.hasOwnProperty.call(THEMES, data.preset)) {
        prefs.preset = data.preset;
      }
      if (typeof data.followSystem === 'boolean') prefs.followSystem = data.followSystem;
      if (DENSITIES.indexOf(data.density) >= 0) prefs.density = data.density;
      if (SCALES.indexOf(data.fontScale) >= 0) prefs.fontScale = data.fontScale;
      if (typeof data.reduceMotion === 'boolean') prefs.reduceMotion = data.reduceMotion;
    } catch (e) {
      /* 隐私模式或损坏数据：回退默认 */
    }
    return prefs;
  }

  function prefersDark() {
    try {
      return window.matchMedia('(prefers-color-scheme: dark)').matches;
    } catch (e) {
      return true;
    }
  }

  function prefersReduced() {
    try {
      return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    } catch (e) {
      return false;
    }
  }

  var prefs = readPrefs();
  var themeId = prefs.preset;
  if (prefs.followSystem) {
    if (!prefersDark()) themeId = 'haoyue';
    else if (themeId === 'haoyue') themeId = DEFAULTS.preset;
  }
  var theme = THEMES[themeId] || THEMES.xuanqing;
  var root = document.documentElement;
  root.dataset.theme = themeId;
  root.dataset.themePreset = prefs.preset;
  root.dataset.themeAppearance = prefs.followSystem ? 'auto' : 'manual';
  root.dataset.themeMode = theme.mode;
  root.dataset.density = prefs.density;
  root.dataset.fontScale = prefs.fontScale;
  root.dataset.reduceMotion = prefs.reduceMotion || prefersReduced() ? 'true' : 'false';
  root.style.colorScheme = theme.mode;
  root.classList.toggle('dark', theme.mode === 'dark');
  root.classList.toggle('light', theme.mode === 'light');
  var metaTheme = document.querySelector('meta[name="theme-color"]');
  if (metaTheme) metaTheme.setAttribute('content', theme.themeColor);
  var metaScheme = document.querySelector('meta[name="color-scheme"]');
  if (metaScheme) metaScheme.setAttribute('content', theme.mode);
})();
