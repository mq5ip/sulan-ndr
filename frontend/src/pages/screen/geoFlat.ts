/** 地理态势平面世界地图的等距圆柱投影与可缩放/平移相机（纯函数，无第三方依赖）。
 * 底图与 geoGlobe 共用 worldMap 的离线世界数据，所有坐标变换集中在此便于单测。 */
import { WORLD_VIEW_W, WORLD_VIEW_H, projectLonLat, arcControlPoint } from './worldMap';

export interface FlatCamera { zoom: number; panX: number; panY: number }
export const FLAT_VIEW_W = WORLD_VIEW_W;
export const FLAT_VIEW_H = WORLD_VIEW_H;
export const FLAT_CX = FLAT_VIEW_W / 2;
export const FLAT_CY = FLAT_VIEW_H / 2;
export const FLAT_MIN_ZOOM = 1;
export const FLAT_MAX_ZOOM = 4;
export const FLAT_ZOOM_STEP = 1.25;
export const FLAT_PAN_LIMIT_X = 1200;
export const FLAT_PAN_LIMIT_Y = 640;
export const FLAT_FOCUS_MIN_ZOOM = 2;
export const INITIAL_FLAT_CAMERA: FlatCamera = { zoom: 1, panX: 0, panY: 0 };

function clampFlat(n: number, min: number, max: number): number { return Math.max(min, Math.min(max, n)); }
export function normalizeFlatCamera(c: FlatCamera): FlatCamera {
  return {
    zoom: clampFlat(Number.isFinite(c.zoom) ? c.zoom : 1, FLAT_MIN_ZOOM, FLAT_MAX_ZOOM),
    panX: clampFlat(Number.isFinite(c.panX) ? c.panX : 0, -FLAT_PAN_LIMIT_X, FLAT_PAN_LIMIT_X),
    panY: clampFlat(Number.isFinite(c.panY) ? c.panY : 0, -FLAT_PAN_LIMIT_Y, FLAT_PAN_LIMIT_Y),
  };
}
export function resetFlatCamera(): FlatCamera { return { ...INITIAL_FLAT_CAMERA }; }
export function isFlatCameraDefault(c: FlatCamera): boolean {
  return Math.abs(c.zoom - 1) < 0.001 && Math.abs(c.panX) < 0.01 && Math.abs(c.panY) < 0.01;
}
export function panFlatCamera(c: FlatCamera, deltaX: number, deltaY: number): FlatCamera {
  return normalizeFlatCamera({ ...c, panX: c.panX + deltaX, panY: c.panY + deltaY });
}
export function zoomFlatCamera(c: FlatCamera, factor: number): FlatCamera {
  if (!Number.isFinite(factor) || factor <= 0) return c;
  return normalizeFlatCamera({ ...c, zoom: c.zoom * factor });
}
export function flatWheelZoomFactor(deltaY: number): number {
  return Math.exp(-clampFlat(Number.isFinite(deltaY) ? deltaY : 0, -1200, 1200) * 0.0012);
}

/** 相机缩放以视图中心为锚点；SVG 背景组使用同一变换，落点/弧线通过坐标函数保持像素尺寸不随缩放变粗。 */
export function flatCameraTransform(c: FlatCamera): string {
  const cc = normalizeFlatCamera(c);
  return `translate(${cc.panX.toFixed(2)} ${cc.panY.toFixed(2)}) translate(${FLAT_CX} ${FLAT_CY}) scale(${cc.zoom.toFixed(3)}) translate(${-FLAT_CX} ${-FLAT_CY})`;
}
export function projectFlatXY(x: number, y: number, c: FlatCamera): { x: number; y: number; visible: boolean } {
  const cc = normalizeFlatCamera(c);
  const px = FLAT_CX + (x - FLAT_CX) * cc.zoom + cc.panX;
  const py = FLAT_CY + (y - FLAT_CY) * cc.zoom + cc.panY;
  return { x: px, y: py, visible: Number.isFinite(px) && Number.isFinite(py) };
}
export function projectFlatPoint(lon: number, lat: number, c: FlatCamera): { x: number; y: number; visible: boolean } {
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return { x: 0, y: 0, visible: false };
  const base = projectLonLat(lon, lat);
  return projectFlatXY(base.x, base.y, c);
}
/** 把平面相机中心到目标经纬度并放大（至少 2 倍），供国家排行和攻击详情定位使用。 */
export function focusFlatLocation(c: FlatCamera, lon: number, lat: number): FlatCamera {
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return c;
  const base = projectLonLat(lon, lat);
  const zoom = Math.max(c.zoom, FLAT_FOCUS_MIN_ZOOM);
  return normalizeFlatCamera({ zoom, panX: -(base.x - FLAT_CX) * zoom, panY: -(base.y - FLAT_CY) * zoom });
}
export interface FlatArcGeometry { d: string; visible: boolean; endX: number; endY: number; angle: number }
/** 平面地图二次贝塞尔攻击弧线；终点切线与箭头旋转角度随相机缩放/平移实时更新。 */
export function buildFlatArc(srcLat: number, srcLon: number, dstLat: number, dstLon: number, c: FlatCamera): FlatArcGeometry {
  if (![srcLat, srcLon, dstLat, dstLon].every((n) => Number.isFinite(n))) return { d: '', visible: false, endX: 0, endY: 0, angle: 0 };
  const sb = projectLonLat(srcLon, srcLat);
  const db = projectLonLat(dstLon, dstLat);
  const cb = arcControlPoint(sb.x, sb.y, db.x, db.y);
  const s = projectFlatXY(sb.x, sb.y, c);
  const d = projectFlatXY(db.x, db.y, c);
  const ctrl = projectFlatXY(cb.cx, cb.cy, c);
  const angle = Math.atan2(d.y - ctrl.y, d.x - ctrl.x) * 180 / Math.PI;
  return {
    d: `M ${s.x.toFixed(1)} ${s.y.toFixed(1)} Q ${ctrl.x.toFixed(1)} ${ctrl.y.toFixed(1)} ${d.x.toFixed(1)} ${d.y.toFixed(1)}`,
    visible: s.visible && d.visible && ctrl.visible,
    endX: d.x, endY: d.y, angle,
  };
}