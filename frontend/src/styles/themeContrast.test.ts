import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import * as chartTheme from '../charts/theme';

type RGBA = [number, number, number, number];
type ThemeName = 'xuanqing' | 'haoyue' | 'liujin' | 'qinglan';
const THEMES: ThemeName[] = ['xuanqing', 'haoyue', 'liujin', 'qinglan'];
const css = readFileSync(resolve(__dirname, 'tokens.css'), 'utf8');

/** 从生产令牌读取每套主题，解析 var 别名；不以复制一份预期十六进制色值作为回归测试。 */
function readThemes(): Record<ThemeName, Record<string, string>> {
  return Object.fromEntries(THEMES.map((theme) => {
    const block = css.match(new RegExp(`html\\[data-theme='${theme}'\\]\\s*\\{([^}]*)\\}`))?.[1];
    if (!block) throw new Error(`missing theme ${theme}`);
    const tokens: Record<string, string> = {};
    for (const m of block.matchAll(/--tj-([\w-]+):\s*([^;]+);/g)) tokens[m[1]] = m[2].trim();
    return [theme, tokens];
  })) as Record<ThemeName, Record<string, string>>;
}
const themes = readThemes();
for (const theme of THEMES) for (const [key, value] of Object.entries(themes[theme])) {
  const alias = value.match(/^var\(--tj-([\w-]+)\)$/)?.[1];
  if (alias) themes[theme][key] = themes[theme][alias];
}

function rgba(value: string): RGBA {
  if (/^#[0-9a-f]{6}$/i.test(value)) return [0, 2, 4].map((i) => parseInt(value.slice(1 + i, 3 + i), 16)).concat(1) as RGBA;
  const p = value.match(/^rgba?\(([^)]+)\)$/)?.[1]?.split(/[ ,/]+/).filter(Boolean).map(Number);
  if (!p || p.length < 3 || p.length > 4) throw new Error(`unsupported color ${value}`);
  return [p[0], p[1], p[2], p[3] ?? 1];
}
function composite(top: RGBA, bottom: RGBA): RGBA {
  const alpha = top[3];
  return [0, 1, 2].map((i) => top[i] * alpha + bottom[i] * (1 - alpha)).concat(1) as RGBA;
}
function luminance(color: RGBA): number {
  const q = color.slice(0, 3).map((x) => x / 255).map((x) => x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
  return 0.2126 * q[0] + 0.7152 * q[1] + 0.0722 * q[2];
}
/** WCAG 2.x 相对亮度比。半透明文字只与已知不透明背景合成；不以画布像素或人工估计替代。 */
function contrast(foreground: RGBA, background: RGBA): number {
  expect(background[3], 'background must be opaque').toBe(1);
  const solid = foreground[3] < 1 ? composite(foreground, background) : foreground;
  const a = luminance(solid);
  const b = luminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}
function token(theme: ThemeName, name: string, surface?: string): RGBA {
  const value = themes[theme][name];
  if (!value) throw new Error(`missing token ${theme}/${name}`);
  const parsed = rgba(value);
  return surface ? composite(parsed, rgba(themes[theme][surface])) : parsed;
}
function check(ratio: number, minimum: number, label: string) {
  expect(ratio, `${label}: ${ratio.toFixed(2)} < ${minimum}`).toBeGreaterThanOrEqual(minimum);
}

describe('四主题 WCAG 对比度契约', () => {
  it('每套主题均提供全部文字、表面、强调、语义和图表令牌', () => {
    const required = ['bg-0','bg-1','bg-2','bg-3','bg-4','text-1','text-2','text-3','text-4','cyan-400','cyan-500','cyan-700','cyan-soft','gold-400','gold-500','gold-soft','cinnabar-400','cinnabar-500','cinnabar-600','cinnabar-soft','on-accent','on-gold','on-ok','ok','warn','simulated','sev-critical','sev-high','sev-medium','sev-low','sev-info','danger',...Array.from({length:8},(_,i)=>`chart-${i+1}`)];
    for (const theme of THEMES) for (const name of required) expect(themes[theme][name], `${theme}/${name}`).toMatch(/^(?:#[0-9a-f]{6}|rgba?\([^)]+\))$/i);
    expect(themes.haoyue['sev-critical']).toBe(themes.haoyue['cinnabar-400']);
    expect(themes.xuanqing['sev-medium']).toBe(themes.xuanqing['gold-400']);
    expect(themes.qinglan.danger).toBe(themes.qinglan['cinnabar-500']);
  });

  it('四级文字在白底/深底及抬升表面均保持 AA，四级仍有清晰层级', () => {
    for (const theme of THEMES) for (let i = 0; i < 5; i++) {
      const surface = `bg-${i}`;
      const ratios = ['text-1','text-2','text-3','text-4'].map((name) => contrast(token(theme,name), token(theme,surface)));
      const floor = [9.5, 6, 5, 4.65];
      ratios.forEach((ratio, j) => check(ratio, floor[j], `${theme}/${surface}/text-${j+1}`));
      expect(ratios[0], `${theme}/${surface}: 一级应高于二级`).toBeGreaterThanOrEqual(ratios[1]);
      expect(ratios[1], `${theme}/${surface}: 二级应高于三级`).toBeGreaterThanOrEqual(ratios[2]);
      expect(ratios[2], `${theme}/${surface}: 三级应高于四级`).toBeGreaterThanOrEqual(ratios[3]);
      expect(token(theme,'text-1')[3]).toBe(1);
    }
  });

  it('语义正文与严重级文字在 bg-0…bg-4 全部 ≥ 4.5:1', () => {
    const semantic = ['cyan-400','gold-400','gold-500','cinnabar-400','ok','warn','simulated','sev-critical','sev-high','sev-medium','sev-low','sev-info'];
    for (const theme of THEMES) for (const fg of semantic) for (let i = 0; i < 5; i++) check(contrast(token(theme,fg), token(theme,`bg-${i}`)), 4.5, `${theme}/${fg} on bg-${i}`);
  });

  it('软色底上的语义文字按真实 alpha 合成后全部 ≥ 4.5:1', () => {
    const pairs = [['cyan-400','cyan-soft'],['gold-500','gold-soft'],['gold-400','gold-soft'],['cinnabar-400','cinnabar-soft'],['ok','cyan-soft']];
    for (const theme of THEMES) for (const [fg, soft] of pairs) for (let i = 0; i < 5; i++) {
      const background = token(theme,soft,`bg-${i}`);
      check(contrast(token(theme,fg), background), 4.5, `${theme}/${fg} on ${soft}/bg-${i}`);
    }
  });

  it('实心主色上的 on-* 文字在默认、悬停、按压、危险各状态 ≥ 4.5:1', () => {
    const pairs = [['on-accent','cyan-500'],['on-accent','cyan-400'],['on-accent','cyan-700'],['on-gold','gold-500'],['on-gold','gold-400'],['on-ok','ok'],['on-accent','cinnabar-500'],['on-accent','cinnabar-400']];
    for (const theme of THEMES) for (const [fg,bg] of pairs) check(contrast(token(theme,fg), token(theme,bg)), 4.5, `${theme}/${fg} on ${bg}`);
  });

  it('默认八系列图表色在所有五个背景上作为非文本图形 ≥ 3:1', () => {
    for (const theme of THEMES) for (let i = 0; i < 8; i++) for (let j = 0; j < 5; j++) check(contrast(token(theme,`chart-${i+1}`), token(theme,`bg-${j}`)), 3, `${theme}/chart-${i+1} on bg-${j}`);
  });
});

describe('图表和 Tailwind 共享同一主题令牌', () => {
  it('图表模块颜色全部引用存在的 --tj-*，不在组件层硬编码主题色', () => {
    const colors = [chartTheme.CHART_CYAN, chartTheme.CHART_CYAN_LIGHT, chartTheme.CHART_CINNABAR, chartTheme.CHART_GOLD, chartTheme.CHART_OK, chartTheme.CHART_TEXT, chartTheme.CHART_TEXT_1, chartTheme.CHART_TEXT_2, chartTheme.CHART_TEXT_DIM, chartTheme.CHART_LINE, chartTheme.CHART_LINE_STRONG, ...chartTheme.CHART_COLORS, ...Object.values(chartTheme.CHART_SEVERITY_COLORS), ...Object.values(chartTheme.CHART_KILL_CHAIN_COLORS)];
    for (const color of colors) expect(color).toMatch(/^var\(--tj-[a-z0-9-]+\)$/);
    const embedded = [JSON.stringify(chartTheme.TJ_THEME), JSON.stringify(chartTheme.tjTooltip), JSON.stringify(chartTheme.tjCategoryAxis), JSON.stringify(chartTheme.tjValueAxis), chartTheme.emptyGraphicOption].join(' ');
    const references = [...embedded.matchAll(/var\(--tj-([a-z0-9-]+)\)/g)].map((m) => m[1]);
    expect(references.length).toBeGreaterThan(10);
    for (const ref of references) for (const theme of THEMES) expect(themes[theme][ref], `${theme}/${ref}`).toBeTruthy();
    expect(chartTheme.TJ_THEME.categoryAxis.axisLabel.color).toBe(chartTheme.CHART_TEXT);
    expect(chartTheme.TJ_THEME.valueAxis.axisLabel.color).toBe(chartTheme.CHART_TEXT);
    expect(chartTheme.TJ_THEME.legend.textStyle.color).toBe(chartTheme.CHART_TEXT);
    expect(chartTheme.TJ_THEME.textStyle.color).toBe(chartTheme.CHART_TEXT);
  });

  it('Tailwind 颜色扩展到令牌，修复的 200/300/400 别名不回落默认调色板', () => {
    const source = readFileSync(resolve(__dirname, '../../tailwind.config.js'), 'utf8');
    const config = new Function(source.replace('export default', 'return'))() as { theme: { extend: { colors: Record<string, unknown> } } };
    const colors = config.theme.extend.colors;
    const walk = (value: unknown, key: string) => {
      if (typeof value === 'string') { expect(value, key).toMatch(/^var\(--tj-[a-z0-9-]+\)$/); return; }
      if (value && typeof value === 'object') for (const [child, v] of Object.entries(value)) walk(v, `${key}.${child}`);
    };
    walk(colors, 'colors');
    expect((colors.cyan as Record<string,string>)['200']).toBe('var(--tj-cyan-400)');
    expect((colors.cyan as Record<string,string>)['300']).toBe('var(--tj-cyan-400)');
    expect((colors.gold as Record<string,string>)['300']).toBe('var(--tj-gold-400)');
    expect((colors.gold as Record<string,string>)['400']).toBe('var(--tj-gold-400)');
    expect((colors.cinnabar as Record<string,string>)['300']).toBe('var(--tj-cinnabar-400)');
    expect((colors.cinnabar as Record<string,string>)['400']).toBe('var(--tj-cinnabar-400)');
  });
});

describe('共享控件的可读性回归守卫', () => {
  const srcRoot = resolve(__dirname, '..');
  function tsxFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => entry.isDirectory() ? tsxFiles(join(dir, entry.name)) : entry.name.endsWith('.tsx') && !entry.name.endsWith('.test.tsx') ? [join(dir, entry.name)] : []);
  }
  it('禁用文字不再靠 opacity 抹除；危险的深朱红不直接用作正文或图标色', () => {
    for (const file of tsxFiles(srcRoot)) {
      const source = readFileSync(file, 'utf8');
      expect(source, file).not.toMatch(/\bdisabled:opacity-\d+/);
      expect(source, file).not.toMatch(/\btext-danger\b/);
      expect(source, file).not.toMatch(/\btext-(cinnabar|cyan)-500\b/);
    }
  });
  it('主按钮按压与危险按钮使用已验证的 on-* 前景，禁用保留可读文字', () => {
    const button = readFileSync(resolve(srcRoot, 'components/ui/Button.tsx'), 'utf8');
    expect(button).toContain('active:text-on-accent');
    expect(button).toContain('bg-cinnabar-500 text-on-accent hover:bg-cinnabar-400');
    expect(button).toContain('disabled:text-ink-3');
    expect(button).not.toContain('bg-cinnabar-600');
    const form = readFileSync(resolve(srcRoot, 'components/ui/Form.tsx'), 'utf8');
    expect(form).toContain('placeholder:text-ink-3');
    expect(form).toContain('disabled:text-ink-3');
    expect(form).toContain('text-cinnabar-400');
    const tabs = readFileSync(resolve(srcRoot, 'components/ui/Tabs.tsx'), 'utf8');
    expect(tabs).toContain('disabled:text-ink-4');
  });
});
