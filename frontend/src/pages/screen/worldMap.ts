// 离线矢量世界地图：基于 world-atlas 110m 陆地 TopoJSON 在构建时打包，运行时不依赖任何外网资源。
// 采用等距圆柱投影（裁剪南极），输出 SVG path 字符串供 GeoPage 直接渲染。
import landTopo from 'world-atlas/land-110m.json';
import { feature } from 'topojson-client';
import type { Topology, GeometryCollection } from 'topojson-specification';
import type { Feature, FeatureCollection, Geometry, Position } from 'geojson';

export const WORLD_VIEW_W = 1000;
export const WORLD_VIEW_H = 420;
/** 投影顶部纬度；底部可见纬度约 -67°（裁剪南极洲） */
export const WORLD_LAT_TOP = 84;
const SCALE = WORLD_VIEW_W / 360;
const MIN_LAT = -55;

/** 经纬度 → SVG 视图坐标（越界值会落在视图外，由 SVG viewBox 裁剪） */
export function projectLonLat(lon: number, lat: number): { x: number; y: number } {
  return {
    x: (lon + 180) * SCALE,
    y: (WORLD_LAT_TOP - lat) * SCALE,
  };
}

function ringToPath(ring: Position[]): string {
  if (!ring || ring.length < 3) return '';
  let d = '';
  for (let i = 0; i < ring.length; i += 1) {
    const p = ring[i];
    if (!p || typeof p[0] !== 'number' || typeof p[1] !== 'number') continue;
    const { x, y } = projectLonLat(p[0], p[1]);
    d += (i === 0 ? 'M' : 'L') + x.toFixed(1) + ' ' + y.toFixed(1);
  }
  return d ? d + 'Z' : '';
}

function geometryMaxLat(geometry: Geometry): number {
  let max = -90;
  const visitRing = (ring: Position[]) => {
    for (const p of ring) {
      if (typeof p[1] === 'number' && p[1] > max) max = p[1];
    }
  };
  if (geometry.type === 'Polygon') {
    geometry.coordinates.forEach(visitRing);
  } else if (geometry.type === 'MultiPolygon') {
    geometry.coordinates.forEach((poly) => poly.forEach(visitRing));
  }
  return max;
}

function buildWorldPath(): string {
  const topo = landTopo as unknown as Topology;
  const land = topo.objects.land as GeometryCollection;
  const fc = feature(topo, land) as unknown as FeatureCollection | Feature;
  const features: Feature[] = 'features' in fc ? fc.features : [fc as Feature];
  const parts: string[] = [];
  for (const f of features) {
    const g = f.geometry;
    if (!g) continue;
    // 跳过南极洲（纬度全部 < -55°）
    if (geometryMaxLat(g) < MIN_LAT) continue;
    if (g.type === 'Polygon') {
      for (const ring of g.coordinates) {
        const d = ringToPath(ring);
        if (d) parts.push(d);
      }
    } else if (g.type === 'MultiPolygon') {
      for (const poly of g.coordinates) {
        for (const ring of poly) {
          const d = ringToPath(ring);
          if (d) parts.push(d);
        }
      }
    }
  }
  return parts.join('');
}

/** 世界陆地轮廓（单个 SVG path d 属性） */
export const WORLD_LAND_PATH: string = buildWorldPath();

/** 原始经纬度陆地区块（多边形 = 外环 + 孔洞）；3D 地球按相机重新投影时使用。 */
export type LonLat = [number, number];
export const WORLD_LAND_POLYGONS: LonLat[][][] = (() => {
  const topo = landTopo as unknown as Topology;
  const land = topo.objects.land as GeometryCollection;
  const fc = feature(topo, land) as unknown as FeatureCollection | Feature;
  const features: Feature[] = 'features' in fc ? fc.features : [fc as Feature];
  const polygons: LonLat[][][] = [];
  const cleanRing = (ring: Position[]): LonLat[] => ring
    .filter((p) => typeof p[0] === 'number' && typeof p[1] === 'number' && Number.isFinite(p[0]) && Number.isFinite(p[1]))
    .map((p) => [p[0], p[1]] as LonLat);
  for (const f of features) {
    const g = f.geometry;
    if (!g || geometryMaxLat(g) < MIN_LAT) continue;
    const polys = g.type === 'Polygon' ? [g.coordinates] : g.type === 'MultiPolygon' ? g.coordinates : [];
    for (const poly of polys) polygons.push(poly.map(cleanRing).filter((r) => r.length >= 3));
  }
  return polygons;
})();

function buildGraticule(): { lon: string[]; lat: string[] } {
  const lon: string[] = [];
  const lat: string[] = [];
  for (let l = -150; l <= 150; l += 30) {
    const top = projectLonLat(l, WORLD_LAT_TOP);
    const bottom = projectLonLat(l, WORLD_LAT_TOP - WORLD_VIEW_H / SCALE);
    lon.push(`M${top.x.toFixed(1)} ${top.y.toFixed(1)}L${top.x.toFixed(1)} ${bottom.y.toFixed(1)}`);
  }
  for (let b = -60; b <= 60; b += 30) {
    const left = projectLonLat(-180, b);
    const right = projectLonLat(180, b);
    lat.push(`M${left.x.toFixed(1)} ${left.y.toFixed(1)}L${right.x.toFixed(1)} ${right.y.toFixed(1)}`);
  }
  return { lon, lat };
}

export const WORLD_GRATICULE = buildGraticule();

/** 弧线控制点：起点→终点连线中点沿法线抬升（弧高随距离增大），超出地图上方时改为向下弯曲 */
export function arcControlPoint(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
): { cx: number; cy: number } {
  const mx = (x1 + x2) / 2;
  const my = (y1 + y2) / 2;
  const dx = x2 - x1;
  const dy = y2 - y1;
  const dist = Math.sqrt(dx * dx + dy * dy);
  if (dist < 1) return { cx: mx, cy: my - 18 };
  // 法线方向（单位向量旋转 90°）
  const nx = -dy / dist;
  const ny = dx / dist;
  const lift = Math.min(160, Math.max(18, dist * 0.26));
  // 让弧线朝屏幕上方拱起
  const sign = ny <= 0 ? 1 : -1;
  const cx = mx + nx * lift * sign;
  const cy = my + ny * lift * sign;
  // 控制点落到地图上方之外时反向
  if (cy < -40) return { cx: mx - nx * lift * sign, cy: my - ny * lift * sign };
  return { cx, cy };
}

/** 两经纬度之间的 SVG 二次贝塞尔弧线 */
export function arcPath(sLat: number, sLon: number, dLat: number, dLon: number): string {
  const s = projectLonLat(sLon, sLat);
  const d = projectLonLat(dLon, dLat);
  const c = arcControlPoint(s.x, s.y, d.x, d.y);
  return `M${s.x.toFixed(1)} ${s.y.toFixed(1)}Q${c.cx.toFixed(1)} ${c.cy.toFixed(1)} ${d.x.toFixed(1)} ${d.y.toFixed(1)}`;
}
