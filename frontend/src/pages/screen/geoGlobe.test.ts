import { describe, expect, it } from 'vitest';
import {
  INITIAL_GLOBE_CAMERA, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM, normalizeLongitude, normalizeGlobeCamera,
  rotateGlobeCamera, panGlobeCamera, zoomGlobeCamera, globeWheelZoomFactor, focusGlobeLocation,
  projectGlobePoint, buildGlobeLandPath, buildGlobeArc, buildGlobeGraticule, resetGlobeCamera,
  isGlobeCameraDefault, cameraFacingArc, GLOBE_PAN_LIMIT_X,
} from './geoGlobe';

describe('地理态势 3D 球面投影纯函数', () => {
  it('初始相机面向亚洲，近端可见、背面隐藏且深度有区别', () => {
    const cn = projectGlobePoint(116.4074, 39.9042, INITIAL_GLOBE_CAMERA);
    const jp = projectGlobePoint(139.6503, 35.6762, INITIAL_GLOBE_CAMERA);
    const us = projectGlobePoint(-74.006, 40.7128, INITIAL_GLOBE_CAMERA);
    expect(cn.visible).toBe(true); expect(jp.visible).toBe(true); expect(us.visible).toBe(false);
    expect(cn.z).toBeGreaterThan(0.3); expect(us.z).toBeLessThan(0);
    expect(Number.isFinite(cn.x + cn.y + jp.x + jp.y)).toBe(true);
    expect(cn.x).toBeGreaterThan(380);
  });

  it('旋转改变相机中心与投影，经度归一化、纬度与缩放有界', () => {
    expect(normalizeLongitude(540)).toBe(-180);
    expect(normalizeLongitude(-540)).toBe(-180);
    const moved = rotateGlobeCamera(INITIAL_GLOBE_CAMERA, 80, 20);
    expect(moved.lon).toBeLessThan(INITIAL_GLOBE_CAMERA.lon);
    expect(moved.lat).toBeGreaterThan(INITIAL_GLOBE_CAMERA.lat);
    expect(projectGlobePoint(116.4, 39.9, moved).x).not.toBeCloseTo(projectGlobePoint(116.4, 39.9, INITIAL_GLOBE_CAMERA).x, 3);
    expect(normalizeGlobeCamera({ lon: 0, lat: 999, zoom: 99, panX: 9999, panY: -9999 })).toEqual({ lon: 0, lat: 78, zoom: GLOBE_MAX_ZOOM, panX: GLOBE_PAN_LIMIT_X, panY: -190 });
    expect(rotateGlobeCamera(INITIAL_GLOBE_CAMERA, 0, -9999).lat).toBe(-68);
  });

  it('缩放、滚轮、平移与复位遵循边界且不改原对象', () => {
    const base = { ...INITIAL_GLOBE_CAMERA };
    expect(zoomGlobeCamera(base, 10).zoom).toBe(GLOBE_MAX_ZOOM);
    expect(zoomGlobeCamera(base, 0.01).zoom).toBe(GLOBE_MIN_ZOOM);
    expect(zoomGlobeCamera(base, Number.NaN)).toBe(base);
    expect(globeWheelZoomFactor(-200)).toBeGreaterThan(1);
    expect(globeWheelZoomFactor(200)).toBeLessThan(1);
    expect(globeWheelZoomFactor(0)).toBe(1);
    expect(panGlobeCamera(base, 9999, -9999)).toMatchObject({ panX: GLOBE_PAN_LIMIT_X, panY: -190 });
    expect(base).toEqual(INITIAL_GLOBE_CAMERA);
    const reset = resetGlobeCamera();
    expect(reset).toEqual(INITIAL_GLOBE_CAMERA); expect(reset).not.toBe(INITIAL_GLOBE_CAMERA);
    expect(isGlobeCameraDefault(reset)).toBe(true);
    expect(isGlobeCameraDefault(zoomGlobeCamera(reset, 1.2))).toBe(false);
  });

  it('区域定位选择目标国家经纬度、至少放大到2倍并清零平移', () => {
    const focused = focusGlobeLocation({ ...INITIAL_GLOBE_CAMERA, panX: 50, panY: -30 }, -74.006, 40.7128);
    expect(focused.lon).toBeCloseTo(-74.006, 6); expect(focused.lat).toBeCloseTo(40.7128, 6);
    expect(focused.zoom).toBe(2); expect(focused.panX).toBe(0); expect(focused.panY).toBe(0);
    expect(projectGlobePoint(-74.006, 40.7128, focused).visible).toBe(true);
    expect(focusGlobeLocation({ ...focused, zoom: 3 }, -74, 40.7).zoom).toBe(3);
    const bad = focusGlobeLocation(focused, Number.NaN, 10);
    expect(bad).toBe(focused);
  });

  it('经纬网与陆地轮廓是有限的可见 SVG 路径，并随相机变化', () => {
    const land = buildGlobeLandPath(INITIAL_GLOBE_CAMERA);
    const rotated = buildGlobeLandPath(rotateGlobeCamera(INITIAL_GLOBE_CAMERA, 140, 10));
    expect(land.length).toBeGreaterThan(500); expect(rotated.length).toBeGreaterThan(500);
    expect(land).not.toBe(rotated);
    expect(land).not.toMatch(/NaN|Infinity/); expect(rotated).not.toMatch(/NaN|Infinity/);
    expect((land.match(/M/g) ?? []).length).toBeGreaterThan(20);
    const grid = buildGlobeGraticule(INITIAL_GLOBE_CAMERA);
    expect(grid.length).toBeGreaterThan(8);
    expect(grid.every((d) => d.startsWith('M') && !/NaN|Infinity/.test(d))).toBe(true);
  });

  it('大圆弧线保留可见段、方向终点与切线角；正面连接可见，穿背面会被裁剪', () => {
    const arc = buildGlobeArc(39.9042, 116.4074, 35.6762, 139.6503, INITIAL_GLOBE_CAMERA);
    expect(arc.visible).toBe(true); expect(arc.d.startsWith('M')).toBe(true);
    expect(arc.d).not.toMatch(/NaN|Infinity/); expect(Number.isFinite(arc.angle)).toBe(true);
    const end = projectGlobePoint(139.6503, 35.6762, INITIAL_GLOBE_CAMERA);
    expect(Math.abs(arc.endX - end.x)).toBeLessThan(12); expect(Math.abs(arc.endY - end.y)).toBeLessThan(12);
    const opposite = buildGlobeArc(40.7128, -74.006, 34.0522, -118.2437, INITIAL_GLOBE_CAMERA);
    expect(opposite.visible).toBe(false); expect(opposite.d).toBe('');
    const facing = cameraFacingArc(INITIAL_GLOBE_CAMERA, 40.7128, -74.006, 34.0522, -118.2437);
    expect(buildGlobeArc(40.7128, -74.006, 34.0522, -118.2437, facing).visible).toBe(true);
  });
});

import { advanceGlobeRotation, arcFlowPhase, attackPulseRadius } from './geoGlobe';

describe('地理态势自动旋转与攻击特效纯函数', () => {
  it('advanceGlobeRotation 按秒推进经度并做边界夹取，不修改原相机', () => {
    const base = { ...INITIAL_GLOBE_CAMERA };
    const moved = advanceGlobeRotation(base, 0.25, 8);
    expect(moved.lon).toBeCloseTo(107, 5);
    expect(moved.lat).toBe(base.lat);
    expect(base.lon).toBe(105);
    expect(advanceGlobeRotation(base, 0, 8)).toBe(base);
    expect(advanceGlobeRotation(base, Number.NaN, 8)).toBe(base);
    // 超过 0.5s 的 delta 被夹取，避免切后台后一次跳太远
    expect(advanceGlobeRotation(base, 10, 8).lon).toBeCloseTo(109, 5);
    // 经度归一化
    expect(advanceGlobeRotation({ ...INITIAL_GLOBE_CAMERA, lon: 179 }, 0.5, 8).lon).toBeCloseTo(-177, 5);
  });
  it('arcFlowPhase 循环返回 0..duration，非法输入安全返回 0', () => {
    expect(arcFlowPhase(0, 3)).toBe(0);
    expect(arcFlowPhase(2.5, 3)).toBeCloseTo(2.5);
    expect(arcFlowPhase(3.5, 3)).toBeCloseTo(0.5);
    expect(arcFlowPhase(-0.5, 3)).toBeCloseTo(2.5);
    expect(arcFlowPhase(1, 0)).toBe(0);
    expect(arcFlowPhase(Number.NaN, 3)).toBe(0);
  });
  it('attackPulseRadius 在 1 秒内扩散、超时返回 null', () => {
    expect(attackPulseRadius(-0.1)).toBeNull();
    expect(attackPulseRadius(0)).toBe(4);
    expect(attackPulseRadius(0.5)).toBeGreaterThan(10);
    expect(attackPulseRadius(1)).toBe(26);
    expect(attackPulseRadius(1.01)).toBeNull();
    expect(attackPulseRadius(Number.NaN)).toBeNull();
  });
});
