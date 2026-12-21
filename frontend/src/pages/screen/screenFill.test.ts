import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

/** 返回 marker 后首个大括号块的完整内容（支持嵌套 @media）。与 screenF26.test.ts 同构，独立维护以锁定 v1.0.15 契约。 */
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

const screenCss = readFileSync(resolve(__dirname, 'screen.css'), 'utf-8');
const f26Css = readFileSync(resolve(__dirname, 'screenF26.css'), 'utf-8');
const topologyCss = readFileSync(resolve(__dirname, 'topology/topology.css'), 'utf-8');
const geoSource = readFileSync(resolve(__dirname, 'GeoPage.tsx'), 'utf-8');
const topologySource = readFileSync(resolve(__dirname, 'TopologyPage.tsx'), 'utf-8');

const WIDE_TALL = '@media (min-width: 1280px) and (min-height: 851px)';
const SHORT_WIDE = '@media (min-width: 1280px) and (max-height: 850px)';
const NARROW = '@media (max-width: 1279px)';
const TOPO_WIDE = '@media (min-width: 1280px)';

const geoWide = block(screenCss, WIDE_TALL);
const topologyWide = block(topologyCss, TOPO_WIDE);

describe('v1.0.15 大屏充盈契约：宽屏高可视区网格行轨拉伸到剩余高度', () => {
  it('Geo 宽高媒体与既有窄屏/宽矮屏分支互补；Topology 宽屏规则须同时覆盖宽而矮窗口；不改写 screenF26 的滚动契约', () => {
    // 窄屏归 F35-01..05（≤1279），宽矮屏归 F26/F35（≥1280 且 ≤850）；宽高分支从 851 起，三段互斥且覆盖全部视口。
    const shortThreshold = Number(/max-height:\s*(\d+)px/.exec(SHORT_WIDE)?.[1]);
    const tallThreshold = Number(/min-height:\s*(\d+)px/.exec(WIDE_TALL)?.[1]);
    const narrowMax = Number(/max-width:\s*(\d+)px/.exec(NARROW)?.[1]);
    const wideMin = Number(/min-width:\s*(\d+)px/.exec(WIDE_TALL)?.[1]);
    expect(shortThreshold).toBe(850);
    expect(tallThreshold).toBe(shortThreshold + 1);
    expect(wideMin).toBe(narrowMax + 1);
    expect(f26Css).toContain('@media (min-width: 1280px) and (max-height: 850px)');
    expect(f26Css).toContain('@media (max-width: 1279px)');
    // 新分支放在 screen.css / topology.css，不进入 F26 的窄屏与宽矮屏块。
    expect(f26Css).not.toContain('min-height: 851px');
    // Topology 若只在 ≥851 生效，1280×720 / 1366×768 等宽而矮窗口仍走 auto 行轨 + 620px 主面板：
    // 右侧详情列的内容高度和会把画布底边顶出面板 overflow 约 66px（裁切）。宽屏规则必须从 1280 起，
    // 高窗口由 1fr 拉伸填满，矮窗口以 min-content 为下限改由网格滚动，不再裁切。
    expect(topologyWide).toContain('grid-auto-rows: minmax(min-content, 1fr);');
    expect(topologyCss).not.toContain('@media (min-width: 1280px) and (min-height: 851px)');
    // 窄屏单列分支（<1280）仍在原处，未被宽屏规则覆盖。
    expect(topologyCss).toContain('@media (max-width: 1279px) {');
  });

  it('Geo：宽屏高屏保留隐式 auto 行轨并以 align-content:stretch 吃满 flex-1 网格，矮到不足时仍可滚动', () => {
    const grid = block(geoWide, '.tj-geo-page .tj-geo-layout-grid.tj-screen-grid {');
    expect(grid).toContain('align-content: stretch;');
    // 只有 auto 尺寸的行轨会被 align-content:stretch 分配剩余高度；不在这里改成固定/内容下限轨道。
    expect(grid).not.toContain('grid-auto-rows');
    expect(grid).not.toContain('overflow-y: hidden');
    expect(grid).not.toContain('height: auto');
    // 基础规则仍是 overflow-y:auto 的滚动容器；min-content 下限让 851px 左右高度不足时出滚动而非裁切。
    const base = block(screenCss, '.tj-screen-grid.tj-geo-layout-grid {');
    expect(base).toContain('overflow-y: auto;');
    expect(base).toContain('align-content: start;');
  });

  it('Geo：宽屏高屏侧栏国家排行随剩余高度伸缩，不再被 440px 封顶或 240px 顶出侧栏', () => {
    const country = block(geoWide, ".tj-geo-page .tj-geo-side .tj-geo-country-wrap > [data-testid='geo-country-list'] {");
    expect(country).toContain('min-height: 0;');
    expect(country).toContain('max-height: none;');
    // 列表自身滚动能力（.tj-geo-scroll）未受影响。
    const scroll = block(screenCss, '.tj-geo-scroll {');
    expect(scroll).toContain('overflow-y: auto;');
    expect(scroll).toContain('overscroll-behavior: contain;');
    // 侧栏仍是 flex 列：实时流/未知位置固定，国家排行 wrap 吃剩余空间。
    expect(geoSource).toContain('tj-geo-country-wrap flex min-h-0 flex-1 flex-col');
    expect(geoSource).toContain('min-h-[240px] flex-1 max-h-[440px]');
    expect(geoSource).toContain('h-[286px] min-h-0');
    expect(geoSource).toContain('h-[194px] min-h-0');
  });

  it('Geo：地图面板/画布把拉伸后的高度传给 SVG 画布，同时保留最小可读高度', () => {
    expect(geoSource).toContain('tj-screen-grid tj-geo-layout-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12');
    expect(geoSource).toContain('col-span-1 min-h-[620px] xl:col-span-9 xl:min-h-0');
    expect(geoSource).toContain('tj-geo-map-body flex min-h-0 flex-1 flex-col');
    expect(geoSource).toContain("tj-geo-map relative min-h-0 flex-1 touch-none overflow-hidden outline-none select-none");
    expect(geoSource).toContain('<svg viewBox={isFlat ? `0 0 ${WORLD_VIEW_W} ${WORLD_VIEW_H}` : `0 0 ${GLOBE_VIEW_W} ${GLOBE_VIEW_H}`} preserveAspectRatio="xMidYMid meet" className="absolute inset-0 h-full w-full"');
    expect(block(screenCss, '.tj-geo-map--3d {')).toContain('min-height: 520px;');
    expect(block(screenCss, '.tj-geo-map--flat {')).toContain('min-height: 520px;');
  });

  it('Topology：宽屏（含宽而矮窗口）网格行轨吃满高度，主面板与 3D 宿主随行轨增长，仍以 min-content 为下限可滚动', () => {
    const grid = block(topologyWide, '.tj-screen-grid.tj-topology-layout-grid {');
    expect(grid).toContain('grid-auto-rows: minmax(min-content, 1fr);');
    expect(grid).toContain('align-content: stretch;');
    expect(grid).not.toContain('overflow-y: hidden');
    expect(grid).not.toContain('height: auto');
    // 既有基础规则保留 overflow-y:auto 与 align-content:start（窄屏/矮屏回退依赖它）。
    expect(topologyCss).toContain('.tj-screen-grid.tj-topology-layout-grid {');
    expect(topologyCss).toContain('overflow-y: auto;');
    expect(topologyCss).toContain('overscroll-behavior: contain;');
    // 行轨拉伸传导链路：grid flex-1 → 主面板/右列 stretch → 宿主 flex-1 → viewport height:100%。
    expect(topologySource).toContain('tj-screen-grid tj-topology-layout-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12');
    expect(topologySource).toContain('col-span-1 min-h-[620px] sm:min-h-[680px] xl:col-span-8 xl:min-h-[620px]');
    expect(topologySource).toContain('bodyClassName="flex min-h-0 flex-1 flex-col"');
    expect(topologySource).toContain('tj-topology-graph-host relative min-h-[480px] flex-1 sm:min-h-[520px]');
    expect(block(topologyCss, '.tj-topology-viewport.tj-topology-viewport--3d {')).toContain('height: 100%;');
    expect(block(topologyCss, '.tj-topology-viewport.tj-topology-viewport--3d {')).toContain('min-height: 460px;');
    // 右侧详情列不参与行轨内在尺寸：否则其内容高度和（约 718px）会把行轨下限抬高，1440x900 多出无谓滚动。
    const side = block(topologyWide, '.tj-topology-page .tj-topology-layout-grid > .tj-topology-side {');
    expect(side).toContain('contain: size;');
    expect(topologySource).toContain('tj-topology-side col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-4');
    // 右列仍是 12 栏栅格里的 4 栏，宽度由栅格给定而不是由内容决定；高度随行轨拉伸。
    expect(topologyWide).toContain('grid-auto-rows: minmax(min-content, 1fr);');
    // 侧栏保留内部滚动：详情与最新关系列表仍是独立滚动区。
    expect(topologySource).toContain('tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-3 pb-3');
    expect(topologySource).toContain('tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-2.5 pb-2');
  });

  it('宽屏高屏分支只作用于两页自己的网格，不波及总览/攻击链等其它大屏', () => {
    const geoBlock = geoWide;
    const topoBlock = topologyWide;
    for (const forbidden of ['tj-overview', 'tj-attack-chain', 'tj-screen-root', 'tj-screen-content']) {
      expect(geoBlock).not.toContain(forbidden);
      expect(topoBlock).not.toContain(forbidden);
    }
    // 窄屏/短屏的 F26 Geo 规则仍带 flex:none + height:auto，不被宽屏分支覆盖（同一选择器只在互补媒体内）。
    expect(block(f26Css, SHORT_WIDE)).toContain('grid-auto-rows: auto;');
    expect(block(f26Css, SHORT_WIDE)).toContain('align-content: start;');
  });
});
