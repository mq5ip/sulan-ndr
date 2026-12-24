/** 地理态势 3D 球面投影（纯函数，无 WebGL 依赖）。相机中心为球面经纬度，支持旋转、缩放、平移与区域聚焦。 */
import { WORLD_LAND_POLYGONS } from './worldMap';

export interface GlobeCamera { lon: number; lat: number; zoom: number; panX: number; panY: number }
export const GLOBE_VIEW_W = 760;
export const GLOBE_VIEW_H = 600;
export const GLOBE_CX = 380;
export const GLOBE_CY = 300;
export const GLOBE_RADIUS = 220;
export const GLOBE_MIN_ZOOM = 1;
export const GLOBE_MAX_ZOOM = 4;
export const GLOBE_ZOOM_STEP = 1.25;
export const GLOBE_PAN_LIMIT_X = 250;
export const GLOBE_PAN_LIMIT_Y = 190;
export const GLOBE_MIN_LAT = -68;
export const GLOBE_MAX_LAT = 78;
export const INITIAL_GLOBE_CAMERA: GlobeCamera = { lon: 105, lat: 22, zoom: 1, panX: 0, panY: 0 };

const DEG = Math.PI / 180;
export function clampNumber(n: number, lo: number, hi: number): number { return Math.max(lo, Math.min(hi, n)); }
export function normalizeLongitude(lon: number): number {
  if (!Number.isFinite(lon)) return 0;
  return ((((lon + 180) % 360) + 360) % 360) - 180;
}
export function normalizeGlobeCamera(c: GlobeCamera): GlobeCamera {
  return {
    lon: normalizeLongitude(c.lon),
    lat: clampNumber(Number.isFinite(c.lat) ? c.lat : INITIAL_GLOBE_CAMERA.lat, GLOBE_MIN_LAT, GLOBE_MAX_LAT),
    zoom: clampNumber(Number.isFinite(c.zoom) ? c.zoom : 1, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM),
    panX: clampNumber(Number.isFinite(c.panX) ? c.panX : 0, -GLOBE_PAN_LIMIT_X, GLOBE_PAN_LIMIT_X),
    panY: clampNumber(Number.isFinite(c.panY) ? c.panY : 0, -GLOBE_PAN_LIMIT_Y, GLOBE_PAN_LIMIT_Y),
  };
}
export function resetGlobeCamera(): GlobeCamera { return { ...INITIAL_GLOBE_CAMERA }; }
export function isGlobeCameraDefault(c: GlobeCamera): boolean {
  return Math.abs(c.lon - INITIAL_GLOBE_CAMERA.lon) < 0.01 && Math.abs(c.lat - INITIAL_GLOBE_CAMERA.lat) < 0.01
    && Math.abs(c.zoom - 1) < 0.001 && Math.abs(c.panX) < 0.01 && Math.abs(c.panY) < 0.01;
}
export function rotateGlobeCamera(c: GlobeCamera, deltaX: number, deltaY: number): GlobeCamera {
  return normalizeGlobeCamera({ ...c, lon: c.lon - deltaX * 0.34 / c.zoom, lat: c.lat + deltaY * 0.28 / c.zoom });
}
export function panGlobeCamera(c: GlobeCamera, deltaX: number, deltaY: number): GlobeCamera {
  return normalizeGlobeCamera({ ...c, panX: c.panX + deltaX, panY: c.panY + deltaY });
}
export function zoomGlobeCamera(c: GlobeCamera, factor: number): GlobeCamera {
  if (!Number.isFinite(factor) || factor <= 0) return c;
  return normalizeGlobeCamera({ ...c, zoom: c.zoom * factor });
}
export function globeWheelZoomFactor(deltaY: number): number {
  return Math.exp(-clampNumber(Number.isFinite(deltaY) ? deltaY : 0, -1200, 1200) * 0.0012);
}
/** 区域聚焦：把相机中心转向目标经纬度并放大；保留对已有更大缩放的尊重。 */
export function focusGlobeLocation(c: GlobeCamera, lon: number, lat: number): GlobeCamera {
  if (!Number.isFinite(lon) || !Number.isFinite(lat)) return c;
  return normalizeGlobeCamera({ ...c, lon, lat, zoom: Math.max(c.zoom, 2), panX: 0, panY: 0 });
}

export interface GlobeVector { x: number; y: number; z: number }
export interface GlobeProjection extends GlobeVector { visible: boolean }
function rotateVector(lon: number, lat: number, camera: GlobeCamera): GlobeVector {
  const d = (lon - camera.lon) * DEG;
  const phi = lat * DEG;
  const phi0 = camera.lat * DEG;
  const cosPhi = Math.cos(phi);
  return {
    x: cosPhi * Math.sin(d),
    y: Math.cos(phi0) * Math.sin(phi) - Math.sin(phi0) * cosPhi * Math.cos(d),
    z: Math.sin(phi0) * Math.sin(phi) + Math.cos(phi0) * cosPhi * Math.cos(d),
  };
}
function screenPoint(v: GlobeVector, camera: GlobeCamera): { x: number; y: number } {
  const scale = GLOBE_RADIUS * camera.zoom;
  return { x: GLOBE_CX + v.x * scale + camera.panX, y: GLOBE_CY - v.y * scale + camera.panY };
}
export function projectGlobePoint(lon: number, lat: number, camera: GlobeCamera): GlobeProjection {
  const v = rotateVector(lon, lat, camera);
  const p = screenPoint(v, camera);
  return { ...p, z: v.z, visible: v.z > 0.008 };
}
/** 裁剪当前可见半球的陆地轮廓并生成 SVG path。背面的经线被裁掉，越过地平线的多边形会补交点。 */
export function buildGlobeLandPath(camera: GlobeCamera): string {
  const parts: string[] = [];
  for (const polygon of WORLD_LAND_POLYGONS) {
    for (const ring of polygon) {
      const verts = ring.map(([lon, lat]) => rotateVector(lon, lat, camera));
      const out: GlobeVector[] = [];
      for (let i = 0; i < verts.length; i += 1) {
        const cur = verts[i];
        const prev = verts[(i + verts.length - 1) % verts.length];
        const curIn = cur.z >= 0;
        const prevIn = prev.z >= 0;
        if (curIn !== prevIn) {
          const t = prev.z / (prev.z - cur.z);
          out.push({ x: prev.x + (cur.x - prev.x) * t, y: prev.y + (cur.y - prev.y) * t, z: 0 });
        }
        if (curIn) out.push(cur);
      }
      if (out.length < 3) continue;
      let d = '';
      for (let i = 0; i < out.length; i += 1) {
        const p = screenPoint(out[i], camera);
        d += (i === 0 ? 'M' : 'L') + p.x.toFixed(1) + ' ' + p.y.toFixed(1);
      }
      parts.push(d + 'Z');
    }
  }
  return parts.join('');
}

/** 球面经纬网：只保留当前可见半球的连续线段，经线每 30°、纬线每 30°。 */
export function buildGlobeGraticule(camera: GlobeCamera): string[] {
  const paths: string[] = [];
  const append = (points: { x: number; y: number; z: number }[]) => {
    let d = '';
    let n = 0;
    for (const p of points) {
      const v = rotateVector(p.x, p.y, camera);
      if (v.z > 0.008) {
        const s = screenPoint(v, camera);
        d += (n === 0 ? 'M' : 'L') + s.x.toFixed(1) + ' ' + s.y.toFixed(1);
        n += 1;
      } else if (n > 0) {
        if (n > 1) paths.push(d);
        d = ''; n = 0;
      }
    }
    if (n > 1) paths.push(d);
  };
  for (let lon = -180; lon < 180; lon += 30) {
    const ring: { x: number; y: number; z: number }[] = [];
    for (let lat = -80; lat <= 80; lat += 4) ring.push({ x: lon, y: lat, z: 0 });
    append(ring);
  }
  for (let lat = -60; lat <= 60; lat += 30) {
    const ring: { x: number; y: number; z: number }[] = [];
    for (let lon = -180; lon <= 180; lon += 4) ring.push({ x: lon, y: lat, z: 0 });
    append(ring);
  }
  return paths;
}

export interface GlobeArcGeometry { d: string; visible: boolean; endX: number; endY: number; angle: number }
function unitVector(lon: number, lat: number): GlobeVector {
  const phi = lat * DEG;
  const lambda = lon * DEG;
  const c = Math.cos(phi);
  return { x: c * Math.cos(lambda), y: c * Math.sin(lambda), z: Math.sin(phi) };
}
/** 大圆航线 + 向外的弧高；返回当前相机可见的最长连续段、终点切线与箭头方向。 */
export function buildGlobeArc(
  srcLat: number, srcLon: number, dstLat: number, dstLon: number, camera: GlobeCamera, steps = 36,
): GlobeArcGeometry {
  const a = unitVector(srcLon, srcLat);
  const b = unitVector(dstLon, dstLat);
  const dot = clampNumber(a.x * b.x + a.y * b.y + a.z * b.z, -1, 1);
  const omega = Math.acos(dot);
  const sinOmega = Math.sin(omega);
  const runs: { x: number; y: number }[][] = [];
  let run: { x: number; y: number }[] = [];
  const phi0 = camera.lat * DEG;
  const lambda0 = camera.lon * DEG;
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps;
    const wa = sinOmega < 0.0001 ? 1 - t : Math.sin((1 - t) * omega) / sinOmega;
    const wb = sinOmega < 0.0001 ? t : Math.sin(t * omega) / sinOmega;
    let vx = a.x * wa + b.x * wb, vy = a.y * wa + b.y * wb, vz = a.z * wa + b.z * wb;
    const len = Math.hypot(vx, vy, vz) || 1;
    const altitude = 1 + (0.08 + 0.12 * Math.min(1, omega / Math.PI)) * Math.sin(Math.PI * t);
    vx = vx / len * altitude; vy = vy / len * altitude; vz = vz / len * altitude;
    const rx = -vx * Math.sin(lambda0) + vy * Math.cos(lambda0);
    const yz = vx * Math.cos(lambda0) + vy * Math.sin(lambda0);
    const ry = Math.cos(phi0) * vz - Math.sin(phi0) * yz;
    const rz = Math.sin(phi0) * vz + Math.cos(phi0) * yz;
    if (rz > 0.012) {
      const scale = GLOBE_RADIUS * camera.zoom;
      run.push({ x: GLOBE_CX + rx * scale + camera.panX, y: GLOBE_CY - ry * scale + camera.panY });
    } else if (run.length > 0) {
      runs.push(run); run = [];
    }
  }
  if (run.length > 0) runs.push(run);
  const best = runs.sort((x, y) => y.length - x.length)[0] ?? [];
  if (best.length < 2) return { d: '', visible: false, endX: 0, endY: 0, angle: 0 };
  const d = best.map((p, i) => (i === 0 ? 'M' : 'L') + p.x.toFixed(1) + ' ' + p.y.toFixed(1)).join('');
  const end = best[best.length - 1];
  const prev = best[best.length - 2];
  return { d, visible: true, endX: end.x, endY: end.y, angle: Math.atan2(end.y - prev.y, end.x - prev.x) * 180 / Math.PI };
}

/** 让某条弧的可见段足够显眼，用于自动将相机转向主要弧线（不改变缩放）。 */
export function cameraFacingArc(c: GlobeCamera, srcLat: number, srcLon: number, dstLat: number, dstLon: number): GlobeCamera {
  const mlat = clampNumber((srcLat + dstLat) / 2, GLOBE_MIN_LAT, GLOBE_MAX_LAT);
  let dl = ((dstLon - srcLon + 540) % 360) - 180;
  const mlon = normalizeLongitude(srcLon + dl / 2);
  return normalizeGlobeCamera({ ...c, lon: mlon, lat: mlat });
}

/** 自动旋转：按秒推进经度（默认约 6°/s），不平移、不改缩放；供 requestAnimationFrame 循环调用。 */
export function advanceGlobeRotation(c: GlobeCamera, deltaSeconds: number, degPerSecond = 6): GlobeCamera {
  const dt = Number.isFinite(deltaSeconds) ? Math.max(0, Math.min(0.5, deltaSeconds)) : 0;
  if (dt <= 0) return c;
  return normalizeGlobeCamera({ ...c, lon: c.lon + dt * degPerSecond });
}

/** 弧线流光粒子进度 0..1（按秒循环）；用于在 SVG 弧线上实时显示沿路径飞行的攻击流。 */
export function arcFlowPhase(seconds: number, durationSeconds: number): number {
  if (!Number.isFinite(seconds) || !Number.isFinite(durationSeconds) || durationSeconds <= 0) return 0;
  const m = seconds % durationSeconds;
  return m < 0 ? m + durationSeconds : m;
}

/** 攻击脉冲环半径：随年龄 0..1 从 r0 扩散到 r1，超过 1 秒后消失。 */
export function attackPulseRadius(ageSeconds: number, r0 = 4, r1 = 26): number | null {
  if (!Number.isFinite(ageSeconds) || ageSeconds < 0 || ageSeconds > 1) return null;
  const t = 1 - (1 - ageSeconds) ** 2;
  return r0 + (r1 - r0) * t;
}
