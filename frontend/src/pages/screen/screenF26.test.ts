import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/** 返回 marker 后首个大括号块的完整内容（支持嵌套 @media）。CSS 解析只用于防止响应式契约回退。 */
function block(source: string, marker: string): string {
  const start = source.indexOf(marker);
  if (start < 0) throw new Error('missing CSS marker: ' + marker);
  const open = marker.endsWith('{') ? start + marker.length - 1 : source.indexOf('{', start + marker.length);
  if (open < 0) throw new Error('missing block for: ' + marker);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === '{') depth++;
    else if (source[i] === '}') {
      depth--;
      if (depth === 0) return source.slice(open + 1, i);
    }
  }
  throw new Error('unclosed block for: ' + marker);
}

const css = readFileSync(resolve(__dirname, 'screenF26.css'), 'utf-8');
const layoutSource = readFileSync(resolve(__dirname, '../../layouts/ScreenLayout.tsx'), 'utf-8');
const geoPageSource = readFileSync(resolve(__dirname, 'GeoPage.tsx'), 'utf-8');
const narrow = block(css, '@media (max-width: 1279px)');
const shell = block(css, '@media (max-width: 1100px)');
const phone = block(css, '@media (max-width: 640px)');

describe('F26 响应式样式契约（1920 桌面规则只在小屏媒体查询内）', () => {
  it('响应式补充样式由大屏壳层引入，未附加在全局或其它页面', () => {
    expect(layoutSource).toContain("import '@/pages/screen/screenF26.css';");
    expect(css).toContain('@media (max-width: 1279px)');
    expect(css).toContain('@media (max-width: 1100px)');
    expect(css).toContain('@media (max-width: 640px)');
  });

  it('1279 以下头部换行、去掉占高描述，操作区不被裁切', () => {
    const row = block(narrow, '.tj-screen-header-row {');
    expect(row).toContain('height: auto;');
    expect(row).toContain('flex-wrap: wrap;');
    expect(block(narrow, '.tj-screen-header-main {')).toContain('flex: 1 1 100%;');
    expect(block(narrow, '.tj-screen-header-desc {')).toContain('display: none;');
    const actions = block(narrow, '.tj-screen-header-actions {');
    expect(actions).toContain('flex: 1 1 100%;');
    expect(actions).toContain('flex-wrap: wrap;');
    expect(actions).toContain('min-width: 0;');
    expect(actions).toContain('max-width: 100%;');
    const panelHeader = block(narrow, '.tj-screen-panel-header {');
    expect(panelHeader).toContain('flex-wrap: wrap;');
  });

  it('总览窄屏只保留页面根一个纵向滚动面，主栅格不再作为独立内滚/裁切层', () => {
    const overview = block(narrow, '.tj-overview-page {');
    expect(overview).toContain('overflow-y: auto;');
    expect(overview).toContain('height: 100%;');
    const main = block(narrow, '.tj-overview-page .tj-overview-main.tj-screen-grid {');
    expect(main).toContain('flex: none;');
    expect(main).toContain('overflow-y: visible;');
    expect(main).toContain('grid-auto-rows: auto;');
    expect(block(narrow, '.tj-overview-page .tj-overview-col {')).toContain('overflow: visible;');
  });

  it('640 以下 KPI 标签/值/单位/辅助行可换行且不被截断，仍保留数字字号层级', () => {
    const label = block(phone, '.tj-screen-kpi-label {');
    expect(label).toContain('white-space: normal;');
    expect(label).toContain('overflow: visible;');
    expect(label).toContain('text-overflow: clip;');
    const row = block(phone, '.tj-screen-kpi-value-row {');
    expect(row).toContain('flex-wrap: wrap;');
    const value = block(phone, '.tj-screen-kpi-value {');
    expect(value).toContain('white-space: normal;');
    expect(value).toContain('overflow: visible;');
    expect(value).toContain('text-overflow: clip;');
    expect(value).toContain('overflow-wrap: anywhere;');
    expect(value).toContain('font-size: 23px;');
    expect(block(phone, '.tj-screen-kpi-sub {')).toContain('overflow-wrap: anywhere;');
    expect(block(phone, '.tj-screen-kpi-icon {')).toContain('width: 20px;');
  });

  it('1100 以下壳层头部/导航/操作区换行且导航可横向滚动，不再挤出右缘', () => {
    const header = block(shell, '.tj-screen-root .tj-screen-header {');
    expect(header).toContain('flex-wrap: wrap;');
    expect(header).toContain('height: auto;');
    const nav = block(shell, '.tj-screen-root .tj-screen-nav {');
    expect(nav).toContain('order: 3;');
    expect(nav).toContain('width: 100%;');
    expect(nav).toContain('overflow-x: auto;');
    expect(nav).toContain('overflow-y: hidden;');
    const actions = block(shell, '.tj-screen-root .tj-screen-actions {');
    expect(actions).toContain('flex-wrap: wrap;');
    expect(actions).toContain('min-width: 0;');
  });

  it('Geo 地图在窄屏保留高度，悬浮详情卡有界滚动；拓扑窄屏隐藏长说明并保全 3D 宿主高度', () => {
    expect(block(narrow, '.tj-geo-page {')).toContain('height: 100%;');
    const point = block(narrow, '.tj-geo-point-detail {');
    expect(point).toContain('max-height: min(72%, 440px);');
    expect(point).toContain('overflow-y: auto;');
    expect(block(narrow, '.tj-topology-page .tj-screen-header-desc {')).toContain('display: none;');
    expect(block(narrow, '.tj-topology-page [data-testid=\x27topology-legend\x27] {')).toContain('flex-wrap: nowrap;');
    expect(block(narrow, '.tj-topology-page .tj-topology-legend__hint {')).toContain('display: none;');
    expect(block(phone, '.tj-geo-map--3d {')).toContain('min-height: 430px;');
  });

  it('减少动效偏好在窄屏控件上同样保留，不重新启用过渡', () => {
    const reduce = block(css, '@media (prefers-reduced-motion: reduce)');
    expect(reduce).toContain('.tj-backend-freshness > summary');
    expect(reduce).toContain('.tj-geo-stream-toggle');
    expect(reduce).toContain('.tj-geo-compact-chip');
    expect(reduce).toContain('transition: none;');
  });
});

const f35 = css.slice(css.indexOf('/* ---------- F35-01..05'));
const f35narrow = block(f35, '@media (max-width: 1279px)');
const f35short = block(f35, '@media (min-width: 1280px) and (max-height: 850px)');

describe('F35 响应式缺陷回归契约：小屏单列顺序流、地图不被压缩、侧栏滚动与滚轮让位', () => {
  it('≤1279 攻击链由页面根容器滚动；栅格、列和面板不再固定 260px 高或保留三列定位', () => {
    expect(block(f35narrow, '.tj-attack-chain-page {')).toContain('overflow-y: auto;');
    const grid = block(f35narrow, '.tj-attack-chain-page .tj-attack-chain-grid.tj-screen-grid {');
    expect(grid).toContain('flex: none;');
    expect(grid).toContain('height: auto;');
    expect(grid).toContain('overflow-y: visible;');
    expect(grid).toContain('grid-auto-rows: auto;');
    expect(grid).toContain('grid-template-columns: minmax(0, 1fr);');
    const column = block(f35narrow, '.tj-attack-chain-page .tj-attack-chain-grid > div {');
    expect(column).toContain('grid-column: 1 / -1;');
    expect(column).toContain('min-width: 0;');
    for (const [id, expected] of [
      ['attack-chain-incident-panel', 'clamp(340px, 40vh, 460px)'],
      ['attack-chain-graph-panel', 'clamp(480px, 62vh, 600px)'],
      ['attack-chain-evidence', 'clamp(360px, 44vh, 500px)'],
      ['attack-chain-timeline', 'clamp(280px, 34vh, 420px)'],
    ] as const) {
      const panel = block(f35narrow, ".tj-attack-chain-page [data-testid='" + id + "'] {");
      expect(panel).toContain('flex: none;');
      expect(panel).toContain('height: ' + expected + ';');
      expect(panel).toContain('min-height: 0;');
    }
  });

  it('≤1279 Geo 栅格/地图主体不再被 flex 压缩，地图保留原有 min-height 并完整显示', () => {
    const grid = block(f35narrow, '.tj-geo-page .tj-geo-layout-grid.tj-screen-grid {');
    expect(grid).toContain('flex: none;');
    expect(grid).toContain('height: auto;');
    expect(grid).toContain('overflow-y: visible;');
    expect(grid).toContain('grid-auto-rows: auto;');
    expect(grid).toContain('align-content: start;');
    expect(block(f35narrow, '.tj-geo-page .tj-geo-map-body {')).toContain('flex: none;');
    expect(block(f35narrow, '.tj-geo-page .tj-geo-map-body {')).toContain('height: auto;');
    expect(block(f35narrow, '.tj-geo-page .tj-geo-map {')).toContain('flex: none;');
    expect(block(f35narrow, '.tj-geo-page .tj-geo-side {')).toContain('min-height: 0;');
    const children = block(f35narrow, '.tj-geo-page .tj-geo-side > .tj-geo-stream-panel,');
    expect(children).toContain('flex: none;');
    expect(children).toContain('min-height: 0;');
    const countries = block(f35narrow, ".tj-geo-page .tj-geo-side .tj-geo-country-wrap > [data-testid='geo-country-list'] {");
    expect(countries).toContain('flex: none;');
    expect(countries).toContain('height: clamp(280px, 44vh, 420px);');
    expect(countries).toContain('max-height: none;');
    expect(geoPageSource).toContain('tj-geo-map-body');
    expect(geoPageSource).toContain('tj-geo-side');
    expect(geoPageSource).toContain('tj-geo-country-wrap');
    expect(geoPageSource).toContain('tj-geo-unknown-wrap');
  });

  it('1280 宽矮屏（如 720 高）右侧顺序流保留、侧栏自身滚动且排行面板有界高度', () => {
    expect(css).toContain('@media (min-width: 1280px) and (max-height: 850px)');
    expect(block(f35short, '.tj-geo-page {')).toContain('overflow-y: auto;');
    expect(block(f35short, '.tj-geo-page .tj-geo-layout-grid.tj-screen-grid {')).toContain('height: auto;');
    expect(block(f35short, '.tj-geo-page .tj-geo-layout-grid.tj-screen-grid {')).toContain('grid-auto-rows: auto;');
    expect(block(f35short, '.tj-geo-page .tj-geo-map-body {')).toContain('flex: none;');
    expect(block(f35short, '.tj-geo-page .tj-geo-map {')).toContain('flex: none;');
    const side = block(f35short, '.tj-geo-page .tj-geo-side {');
    expect(side).toContain('min-height: 0;');
    expect(side).toContain('overflow-y: auto;');
    expect(side).toContain('overscroll-behavior: contain;');
    expect(block(f35short, '.tj-geo-page .tj-geo-side > * {')).toContain('flex: none;');
    const countries = block(f35short, ".tj-geo-page .tj-geo-side .tj-geo-country-wrap > [data-testid='geo-country-list'] {");
    expect(countries).toContain('flex: none;');
    expect(countries).toContain('height: clamp(240px, 30vh, 300px);');
    expect(countries).toContain('max-height: none;');
  });

  it('大屏滚轮先让位给可滚祖先，再在无滚动余量时缩放', () => {
    expect(layoutSource).toContain('export function canScrollWheelTarget(');
    expect(layoutSource).toContain('if (canScrollWheelTarget(e.target, e.deltaY, el)) return;');
    const body = layoutSource.slice(layoutSource.indexOf('const onWheel = (e: WheelEvent) => {'));
    const allow = body.indexOf('canScrollWheelTarget(e.target, e.deltaY, el)');
    const zoom = body.indexOf('e.preventDefault();', allow);
    expect(allow).toBeGreaterThanOrEqual(0);
    expect(zoom).toBeGreaterThan(allow);
  });
});
