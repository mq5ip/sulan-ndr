import { describe, expect, it } from 'vitest';
import { projectLonLat, arcControlPoint } from './worldMap';
import {
  FLAT_CX, FLAT_CY, FLAT_VIEW_W, FLAT_VIEW_H, FLAT_MIN_ZOOM, FLAT_MAX_ZOOM,
  INITIAL_FLAT_CAMERA, normalizeFlatCamera, resetFlatCamera, isFlatCameraDefault,
  panFlatCamera, zoomFlatCamera, flatWheelZoomFactor, flatCameraTransform,
  projectFlatPoint, focusFlatLocation, buildFlatArc,
} from './geoFlat';

describe('geoFlat 平面世界地图投影与相机', () => {
  it('默认相机为等距圆柱 1000×420 视图中心，复位是独立副本', () => {
    expect(FLAT_VIEW_W).toBe(1000); expect(FLAT_VIEW_H).toBe(420);
    expect(FLAT_CX).toBe(500); expect(FLAT_CY).toBe(210);
    expect(INITIAL_FLAT_CAMERA).toEqual({ zoom: 1, panX: 0, panY: 0 });
    const reset = resetFlatCamera(); reset.panX = 99;
    expect(INITIAL_FLAT_CAMERA.panX).toBe(0);
    expect(isFlatCameraDefault(resetFlatCamera())).toBe(true);
    expect(isFlatCameraDefault(panFlatCamera(resetFlatCamera(), 1, 0))).toBe(false);
  });

  it('非法/越界相机值归一化，不产生 NaN；缩放与平移有界', () => {
    expect(normalizeFlatCamera({ zoom: Number.NaN, panX: Number.POSITIVE_INFINITY, panY: Number.NaN })).toEqual({ zoom: 1, panX: 0, panY: 0 });
    expect(normalizeFlatCamera({ zoom: 99, panX: 99999, panY: -99999 }).zoom).toBe(FLAT_MAX_ZOOM);
    expect(normalizeFlatCamera({ zoom: 0.01, panX: 0, panY: 0 }).zoom).toBe(FLAT_MIN_ZOOM);
    const panned = panFlatCamera({ zoom: 1, panX: 0, panY: 0 }, 2000, -2000);
    expect(panned.panX).toBe(1200); expect(panned.panY).toBe(-640);
    expect(zoomFlatCamera({ zoom: 1, panX: 0, panY: 0 }, Number.NaN)).toEqual({ zoom: 1, panX: 0, panY: 0 });
    expect(zoomFlatCamera({ zoom: 1, panX: 0, panY: 0 }, 4).zoom).toBe(4);
  });

  it('落点沿用 worldMap 的等距圆柱投影，缩放围绕中心、平移到屏幕坐标', () => {
    expect(projectFlatPoint(0, 0, INITIAL_FLAT_CAMERA)).toMatchObject({ x: 500, y: expect.closeTo((84 - 0) * (1000 / 360), 6), visible: true });
    const c = { zoom: 2, panX: 30, panY: -20 };
    const base = projectLonLat(116.4, 39.9);
    const p = projectFlatPoint(116.4, 39.9, c);
    expect(p.x).toBeCloseTo(FLAT_CX + (base.x - FLAT_CX) * 2 + 30, 5);
    expect(p.y).toBeCloseTo(FLAT_CY + (base.y - FLAT_CY) * 2 - 20, 5);
    expect(p.visible).toBe(true);
    expect(projectFlatPoint(Number.NaN, 39, c).visible).toBe(false);
    expect(flatCameraTransform(c)).toContain('translate(30.00 -20.00) translate(500 210) scale(2.000) translate(-500 -210)');
  });

  it('滚轮缩放方向正确且单调：向上放大、向下缩小，异常值与 clamp', () => {
    expect(flatWheelZoomFactor(-240)).toBeGreaterThan(1);
    expect(flatWheelZoomFactor(240)).toBeLessThan(1);
    expect(flatWheelZoomFactor(Number.NaN)).toBe(1);
    expect(flatWheelZoomFactor(-99999)).toBe(flatWheelZoomFactor(-1200));
    expect(flatWheelZoomFactor(99999)).toBe(flatWheelZoomFactor(1200));
    expect(flatWheelZoomFactor(-1200)).toBeGreaterThan(flatWheelZoomFactor(-240));
    const base = { zoom: 1, panX: 0, panY: 0 };
    expect(zoomFlatCamera(base, flatWheelZoomFactor(-240)).zoom).toBeGreaterThan(1);
    expect(zoomFlatCamera(base, flatWheelZoomFactor(99999)).zoom).toBe(FLAT_MIN_ZOOM);
  });

  it('聚焦某国/攻击中点把目标投到屏幕中心并至少放大 2 倍，非法经纬度不改变相机', () => {
    const base = resetFlatCamera();
    const focused = focusFlatLocation(base, -74.006, 40.7128);
    expect(focused.zoom).toBeGreaterThanOrEqual(2);
    const p = projectFlatPoint(-74.006, 40.7128, focused);
    expect(p.x).toBeCloseTo(FLAT_CX, 4); expect(p.y).toBeCloseTo(FLAT_CY, 4);
    const alreadyZoomed = focusFlatLocation({ zoom: 3.2, panX: 0, panY: 0 }, 116.4, 39.9);
    expect(alreadyZoomed.zoom).toBe(3.2);
    expect(projectFlatPoint(116.4, 39.9, alreadyZoomed).x).toBeCloseTo(FLAT_CX, 3);
    expect(focusFlatLocation(base, Number.NaN, 0)).toBe(base);
  });

  it('平面攻击弧线控制点、终点与方向箭头随相机变换；方向相反时弧线/箭头方向也相反', () => {
    const c = { zoom: 1.5, panX: 20, panY: -10 };
    const g = buildFlatArc(39.9042, 116.4074, 35.6762, 139.6503, c);
    expect(g.visible).toBe(true); expect(g.d).toMatch(/^M \d/); expect(g.d).toContain(' Q ');
    const d = projectFlatPoint(139.6503, 35.6762, c);
    const s = projectFlatPoint(116.4074, 39.9042, c);
    expect(g.endX).toBeCloseTo(d.x, 1); expect(g.endY).toBeCloseTo(d.y, 1);
    const sb = projectLonLat(116.4074, 39.9042), db = projectLonLat(139.6503, 35.6762);
    const ctrl = arcControlPoint(sb.x, sb.y, db.x, db.y);
    const expectedAngle = Math.atan2(d.y - (FLAT_CY + (ctrl.cy - FLAT_CY) * c.zoom + c.panY), d.x - (FLAT_CX + (ctrl.cx - FLAT_CX) * c.zoom + c.panX)) * 180 / Math.PI;
    expect(g.angle).toBeCloseTo(expectedAngle, 5);
    expect(g.angle).toBeCloseTo(Math.atan2(d.y - (FLAT_CY + (ctrl.cy - FLAT_CY) * c.zoom + c.panY), d.x - (FLAT_CX + (ctrl.cx - FLAT_CX) * c.zoom + c.panX)) * 180 / Math.PI, 4);
    const moved = buildFlatArc(39.9042, 116.4074, 35.6762, 139.6503, panFlatCamera(c, 40, 0));
    expect(moved.endX).toBeCloseTo(g.endX + 40, 1);
    const reverse = buildFlatArc(35.6762, 139.6503, 39.9042, 116.4074, c);
    expect(reverse.endX).toBeCloseTo(s.x, 1); expect(reverse.visible).toBe(true);
    expect(buildFlatArc(Number.NaN, 0, 0, 0, c)).toMatchObject({ visible: false, d: '' });
  });
});