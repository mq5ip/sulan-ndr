import { describe, expect, it } from 'vitest';
import {
  INITIAL_TOPOLOGY_VIEW,
  TOPOLOGY_FIT_MAX,
  TOPOLOGY_FIT_MIN,
  TOPOLOGY_MAX_ZOOM,
  TOPOLOGY_MIN_ZOOM,
  TOPOLOGY_PAN_SLACK,
  TOPOLOGY_ZOOM_STEP,
  clampPanAtZoom,
  clampZoom,
  fitScaleFor,
  isTopologyViewDirty,
  panTopologyBy,
  topologyOffsets,
  topologyPanBounds,
  wheelZoomFactor,
  zoomTopologyAt,
  zoomTopologyByStep,
  type TopologyViewportDims,
} from './topologyView';

const DIMS: TopologyViewportDims = { viewportWidth: 1000, viewportHeight: 600, contentWidth: 968, contentHeight: 600 };
const WIDE: TopologyViewportDims = { viewportWidth: 1200, viewportHeight: 800, contentWidth: 968, contentHeight: 600 };

describe('topologyView 适配缩放', () => {
  it('fit 取宽高较小比例并夹在 0.3–1.15 之间', () => {
    expect(fitScaleFor(DIMS)).toBeCloseTo(1, 6);
    expect(fitScaleFor({ ...DIMS, viewportWidth: 2000, viewportHeight: 1200 })).toBe(TOPOLOGY_FIT_MAX);
    expect(fitScaleFor({ ...DIMS, viewportWidth: 100, viewportHeight: 100 })).toBe(TOPOLOGY_FIT_MIN);
  });

  it('fitHeight 覆盖适配基准高度，展开后仍按折叠态适配', () => {
    const tall = { ...DIMS, contentHeight: 2400, fitHeight: 1200 };
    expect(fitScaleFor(tall)).toBeCloseTo(0.5, 6);
    expect(fitScaleFor({ ...tall, fitHeight: undefined })).toBe(TOPOLOGY_FIT_MIN);
  });

  it('非法/缺失尺寸回退到 1，不产生 NaN 或零缩放', () => {
    expect(fitScaleFor({ ...DIMS, viewportWidth: 0 })).toBe(1);
    expect(fitScaleFor({ ...DIMS, viewportHeight: -1 })).toBe(1);
    expect(fitScaleFor({ ...DIMS, contentWidth: 0 })).toBe(1);
    expect(fitScaleFor({ ...DIMS, contentHeight: Number.NaN })).toBe(1);
  });
});

describe('topologyView 居中与缩放', () => {
  it('初始视图在视口内居中，平移量叠加到居中偏移', () => {
    const fit = TOPOLOGY_FIT_MAX;
    const o = topologyOffsets({ zoom: 1, panX: 0, panY: 0 }, WIDE);
    expect(o.fit).toBeCloseTo(fit, 6);
    expect(o.scale).toBeCloseTo(fit, 6);
    expect(o.offsetX).toBeCloseTo((1200 - 968 * fit) / 2, 5);
    expect(o.offsetY).toBeCloseTo((800 - 600 * fit) / 2, 5);
    const panned = topologyOffsets({ zoom: 1, panX: 10, panY: -5 }, WIDE);
    expect(panned.offsetX).toBeCloseTo(o.offsetX + 10, 5);
    expect(panned.offsetY).toBeCloseTo(o.offsetY - 5, 5);
  });

  it('以焦点缩放时焦点下的内容坐标保持不动', () => {
    const focalX = 400;
    const focalY = 250;
    const before = topologyOffsets(INITIAL_TOPOLOGY_VIEW, DIMS);
    const anchorBefore = { x: (focalX - before.offsetX) / before.scale, y: (focalY - before.offsetY) / before.scale };
    const next = zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, 1.25, focalX, focalY, DIMS);
    expect(next.zoom).toBeCloseTo(1.25, 6);
    const after = topologyOffsets(next, DIMS);
    expect((focalX - after.offsetX) / after.scale).toBeCloseTo(anchorBefore.x, 5);
    expect((focalY - after.offsetY) / after.scale).toBeCloseTo(anchorBefore.y, 5);
  });

  it('带平移的视图再次以焦点缩放仍保持锚点', () => {
    const view = { zoom: 1.25, panX: 25, panY: 12.5 };
    const focalX = 400;
    const focalY = 250;
    const before = topologyOffsets(view, DIMS);
    const anchor = { x: (focalX - before.offsetX) / before.scale, y: (focalY - before.offsetY) / before.scale };
    const next = zoomTopologyAt(view, 1.2, focalX, focalY, DIMS);
    expect(next.zoom).toBeCloseTo(1.5, 6);
    const after = topologyOffsets(next, DIMS);
    expect((focalX - after.offsetX) / after.scale).toBeCloseTo(anchor.x, 5);
    expect((focalY - after.offsetY) / after.scale).toBeCloseTo(anchor.y, 5);
  });

  it('缩放夹在最小/最大倍率内，越界时不再变化', () => {
    expect(clampZoom(0.01)).toBe(TOPOLOGY_MIN_ZOOM);
    expect(clampZoom(99)).toBe(TOPOLOGY_MAX_ZOOM);
    expect(clampZoom(Number.NaN)).toBe(1);
    expect(clampZoom(Number.POSITIVE_INFINITY)).toBe(1);
    expect(clampZoom(1.5)).toBe(1.5);
    const maxed = zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, 100, 400, 250, DIMS);
    expect(maxed.zoom).toBe(TOPOLOGY_MAX_ZOOM);
    const again = zoomTopologyAt(maxed, 2, 400, 250, DIMS);
    expect(again).toEqual(maxed);
    expect(zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, 0.0001, 400, 250, DIMS).zoom).toBe(TOPOLOGY_MIN_ZOOM);
  });

  it('非法缩放因子原样返回夹取后的视图', () => {
    const z = zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, 0, 400, 250, DIMS);
    expect(z).toEqual({ zoom: 1, panX: 0, panY: 0 });
    expect(zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, Number.NaN, 400, 250, DIMS)).toEqual({ zoom: 1, panX: 0, panY: 0 });
    expect(zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, -2, 400, 250, DIMS)).toEqual({ zoom: 1, panX: 0, panY: 0 });
  });

  it('键盘/按钮步进以视口中心缩放，倍率 1.25', () => {
    const once = zoomTopologyByStep(INITIAL_TOPOLOGY_VIEW, 1, DIMS);
    expect(TOPOLOGY_ZOOM_STEP).toBe(1.25);
    expect(once.zoom).toBeCloseTo(1.25, 6);
    const twice = zoomTopologyByStep(once, 1, DIMS);
    expect(twice.zoom).toBeCloseTo(1.5625, 6);
    const back = zoomTopologyByStep(once, -1, DIMS);
    expect(back.zoom).toBeCloseTo(1, 6);
    const out = zoomTopologyByStep(INITIAL_TOPOLOGY_VIEW, -1, DIMS);
    expect(out.zoom).toBeCloseTo(0.8, 6);
  });

  it('滚轮倍率：上滚放大、下滚缩小，单次封顶 ±600 像素，非法值中性', () => {
    expect(wheelZoomFactor(0)).toBe(1);
    expect(wheelZoomFactor(Number.NaN)).toBe(1);
    expect(wheelZoomFactor(-300)).toBeCloseTo(Math.exp(0.45), 6);
    expect(wheelZoomFactor(300)).toBeCloseTo(Math.exp(-0.45), 6);
    expect(wheelZoomFactor(-300)).toBeGreaterThan(1);
    expect(wheelZoomFactor(300)).toBeLessThan(1);
    expect(wheelZoomFactor(-6000)).toBeCloseTo(wheelZoomFactor(-600), 8);
    expect(wheelZoomFactor(6000)).toBeCloseTo(wheelZoomFactor(600), 8);
    expect(wheelZoomFactor(-600)).toBeCloseTo(Math.exp(0.9), 6);
    expect(wheelZoomFactor(600)).toBeCloseTo(Math.exp(-0.9), 6);
  });
});

describe('topologyView 平移与 dirty 判定', () => {
  it('平移边界随缩放扩大，并保留视口余量', () => {
    const b1 = topologyPanBounds(1, WIDE);
    const fit = fitScaleFor(WIDE);
    expect(b1.x).toBeCloseTo(Math.max(0, (968 * fit - 1200) / 2) + 1200 * TOPOLOGY_PAN_SLACK, 5);
    expect(b1.y).toBeCloseTo(Math.max(0, (600 * fit - 800) / 2) + 800 * TOPOLOGY_PAN_SLACK, 5);
    const b3 = topologyPanBounds(3, WIDE);
    expect(b3.x).toBeGreaterThan(b1.x);
    expect(b3.y).toBeGreaterThan(b1.y);
    expect(topologyPanBounds(99, WIDE)).toEqual(topologyPanBounds(TOPOLOGY_MAX_ZOOM, WIDE));
  });

  it('平移被夹在对称边界内，NaN 平移归零', () => {
    const bounds = topologyPanBounds(1, WIDE);
    const far = panTopologyBy(INITIAL_TOPOLOGY_VIEW, 99999, -99999, WIDE);
    expect(far.panX).toBeCloseTo(bounds.x, 5);
    expect(far.panY).toBeCloseTo(-bounds.y, 5);
    expect(far.zoom).toBe(1);
    const small = panTopologyBy(INITIAL_TOPOLOGY_VIEW, 10, -5, WIDE);
    expect(small.panX).toBe(10);
    expect(small.panY).toBe(-5);
    const bad = clampPanAtZoom(Number.NaN, Number.NaN, 1, WIDE);
    expect(bad.panX).toBe(0);
    expect(bad.panY).toBe(0);
    expect(clampPanAtZoom(99999, 99999, 1, WIDE)).toEqual({ zoom: 1, panX: bounds.x, panY: bounds.y });
    expect(clampPanAtZoom(0, 0, 99, WIDE).zoom).toBe(TOPOLOGY_MAX_ZOOM);
  });

  it('dirty 仅在缩放或平移偏离初始值时成立', () => {
    expect(isTopologyViewDirty(INITIAL_TOPOLOGY_VIEW)).toBe(false);
    expect(isTopologyViewDirty({ zoom: 1.2, panX: 0, panY: 0 })).toBe(true);
    expect(isTopologyViewDirty({ zoom: 1, panX: 1, panY: 0 })).toBe(true);
    expect(isTopologyViewDirty({ zoom: 1, panX: 0, panY: -2 })).toBe(true);
    expect(zoomTopologyAt(INITIAL_TOPOLOGY_VIEW, 1, 0, 0, DIMS)).toEqual({ zoom: 1, panX: 0, panY: 0 });
  });
});
