/**
 * 访问关系图的视口变换（纯函数，无 DOM 依赖）。
 *
 * 画布坐标 → 屏幕坐标：screen = content * (fit * zoom) + offset
 *   fit    = clamp(min(vw / contentWidth, vh / fitHeight), 0.3, 1.15)   // 自适应容器
 *   offset = 居中偏移 + 用户平移
 * 用户操作只改 zoom / panX / panY；数据刷新（同一 scope）不重建这些状态。
 */

export interface TopologyView {
  zoom: number;
  panX: number;
  panY: number;
  dirty: boolean;
}

export type TopologyViewTransform = Pick<TopologyView, 'zoom' | 'panX' | 'panY'>;

export interface TopologyViewportDims {
  viewportWidth: number;
  viewportHeight: number;
  contentWidth: number;
  /** 当前实际内容高度（展开后可能远大于默认值），用于平移边界 */
  contentHeight: number;
  /** 适配缩放使用的基准高度（默认折叠态）；缺省等于 contentHeight */
  fitHeight?: number;
}

export const TOPOLOGY_MIN_ZOOM = 0.5;
export const TOPOLOGY_MAX_ZOOM = 3.5;
export const TOPOLOGY_ZOOM_STEP = 1.25;
export const TOPOLOGY_FIT_MIN = 0.3;
export const TOPOLOGY_FIT_MAX = 1.15;
/** 平移越过内容边界后仍允许的视口余量比例（避免把图拖出屏幕） */
export const TOPOLOGY_PAN_SLACK = 0.4;
export const TOPOLOGY_PAN_STEP = 48;
export const TOPOLOGY_FALLBACK_VIEWPORT = { width: 960, height: 560 };

export const INITIAL_TOPOLOGY_VIEW: TopologyView = { zoom: 1, panX: 0, panY: 0, dirty: false };

function fitHeightOf(dims: TopologyViewportDims): number {
  return dims.fitHeight ?? dims.contentHeight;
}

export function clampZoom(zoom: number): number {
  if (!Number.isFinite(zoom)) return 1;
  return Math.min(TOPOLOGY_MAX_ZOOM, Math.max(TOPOLOGY_MIN_ZOOM, zoom));
}

/** 适配比例：默认让整张图完整落在视口内，并限制在 0.3–1.15 之间 */
export function fitScaleFor(dims: TopologyViewportDims): number {
  const { viewportWidth: vw, viewportHeight: vh, contentWidth: cw } = dims;
  const fitH = fitHeightOf(dims);
  if (!(vw > 0 && vh > 0 && cw > 0 && fitH > 0)) return 1;
  const fit = Math.min(vw / cw, vh / fitH);
  if (!Number.isFinite(fit) || fit <= 0) return 1;
  return Math.min(TOPOLOGY_FIT_MAX, Math.max(TOPOLOGY_FIT_MIN, fit));
}

export function topologyOffsets(
  view: TopologyViewTransform,
  dims: TopologyViewportDims,
): { fit: number; scale: number; offsetX: number; offsetY: number } {
  const fit = fitScaleFor(dims);
  const zoom = Number.isFinite(view.zoom) && view.zoom > 0 ? view.zoom : 1;
  const scale = fit * zoom;
  return {
    fit,
    scale,
    offsetX: (dims.viewportWidth - dims.contentWidth * scale) / 2 + view.panX,
    offsetY: (dims.viewportHeight - fitHeightOf(dims) * scale) / 2 + view.panY,
  };
}

/** 给定缩放下的平移限幅（对称）：内容超出视口的一半 + 视口 40% 余量 */
export function topologyPanBounds(
  zoom: number,
  dims: TopologyViewportDims,
): { x: number; y: number } {
  const z = clampZoom(zoom);
  const scale = fitScaleFor(dims) * z;
  return {
    x: Math.max(0, (dims.contentWidth * scale - dims.viewportWidth) / 2) + dims.viewportWidth * TOPOLOGY_PAN_SLACK,
    y: Math.max(0, (dims.contentHeight * scale - dims.viewportHeight) / 2) + dims.viewportHeight * TOPOLOGY_PAN_SLACK,
  };
}

export function clampPanAtZoom(
  panX: number,
  panY: number,
  zoom: number,
  dims: TopologyViewportDims,
): TopologyViewTransform {
  const z = clampZoom(zoom);
  const bounds = topologyPanBounds(z, dims);
  const safeX = Number.isFinite(panX) ? panX : 0;
  const safeY = Number.isFinite(panY) ? panY : 0;
  return {
    zoom: z,
    panX: Math.min(bounds.x, Math.max(-bounds.x, safeX)),
    panY: Math.min(bounds.y, Math.max(-bounds.y, safeY)),
  };
}

/** 以视口内某个焦点为锚缩放：缩放前后焦点下的内容坐标保持不变 */
export function zoomTopologyAt(
  view: TopologyViewTransform,
  factor: number,
  focalX: number,
  focalY: number,
  dims: TopologyViewportDims,
): TopologyViewTransform {
  const zoom0 = clampZoom(view.zoom);
  const before = clampPanAtZoom(view.panX, view.panY, zoom0, dims);
  if (!Number.isFinite(factor) || factor <= 0) return before;
  const zoom1 = clampZoom(zoom0 * factor);
  if (Math.abs(zoom1 - zoom0) < 1e-9) return before;

  const fit = fitScaleFor(dims);
  const fitH = fitHeightOf(dims);
  const scale0 = fit * zoom0;
  const center0X = (dims.viewportWidth - dims.contentWidth * scale0) / 2;
  const center0Y = (dims.viewportHeight - fitH * scale0) / 2;
  const anchorContentX = (focalX - center0X - before.panX) / scale0;
  const anchorContentY = (focalY - center0Y - before.panY) / scale0;

  const scale1 = fit * zoom1;
  const center1X = (dims.viewportWidth - dims.contentWidth * scale1) / 2;
  const center1Y = (dims.viewportHeight - fitH * scale1) / 2;
  return clampPanAtZoom(
    focalX - anchorContentX * scale1 - center1X,
    focalY - anchorContentY * scale1 - center1Y,
    zoom1,
    dims,
  );
}

export function panTopologyBy(
  view: TopologyViewTransform,
  dx: number,
  dy: number,
  dims: TopologyViewportDims,
): TopologyViewTransform {
  return clampPanAtZoom(view.panX + dx, view.panY + dy, view.zoom, dims);
}

/** 键盘 / 按钮缩放：以视口中心为焦点，倍率 1.25 */
export function zoomTopologyByStep(
  view: TopologyViewTransform,
  direction: 1 | -1,
  dims: TopologyViewportDims,
): TopologyViewTransform {
  const factor = direction > 0 ? TOPOLOGY_ZOOM_STEP : 1 / TOPOLOGY_ZOOM_STEP;
  return zoomTopologyAt(view, factor, dims.viewportWidth / 2, dims.viewportHeight / 2, dims);
}

/** 滚轮倍率：向上滚（deltaY<0）放大，向下滚缩小；单次事件封顶 ±600（像素） */
export function wheelZoomFactor(deltaY: number): number {
  if (!Number.isFinite(deltaY) || deltaY === 0) return 1;
  const clamped = Math.max(-600, Math.min(600, deltaY));
  return Math.exp(-clamped * 0.0015);
}

export function isTopologyViewDirty(view: TopologyViewTransform): boolean {
  return view.zoom !== 1 || view.panX !== 0 || view.panY !== 0;
}
