/**
 * 3D 访问关系场景的纯数学层（零依赖 / 无 DOM）。
 * 相机围绕场景中心的垂直轴旋转（偏航 yaw）并调整俯仰（pitch），
 * 再以透视投影把世界坐标压到平面的 SVG / DOM 坐标。
 * 缩放与平移由画布 CSS transform 应用，刷新数据不会重建相机。
 */
import type { TopologyLaneKey } from './topologyLayout';
import { TOPOLOGY_MAX_ZOOM, TOPOLOGY_MIN_ZOOM, TOPOLOGY_ZOOM_STEP, clampZoom } from './topologyView';

export interface TopologyCamera {
  yaw: number;
  pitch: number;
  zoom: number;
  panX: number;
  panY: number;
}

export interface ScenePoint3D {
  x: number;
  y: number;
  z: number;
}

export interface ProjectedPoint {
  x: number;
  y: number;
  /** 透视后的深度（越大越靠近观察者） */
  depth: number;
  perspective: number;
}

export const INITIAL_TOPOLOGY_CAMERA: Readonly<TopologyCamera> = Object.freeze({
  yaw: -28,
  pitch: 24,
  zoom: 1,
  panX: 0,
  panY: 0,
});
export const TOPOLOGY_PITCH_MIN = -12;
export const TOPOLOGY_PITCH_MAX = 72;
export const TOPOLOGY_PAN_LIMIT = 420;
export const TOPOLOGY_SCENE_WIDTH = 1060;
export const TOPOLOGY_SCENE_HEIGHT = 690;
export const TOPOLOGY_CAMERA_FOCAL = 920;
export const TOPOLOGY_FALLBACK_DIMS = { width: 960, height: 560 } as const;

const LANE_ORBIT: Record<TopologyLaneKey, { phase: number; radius: number; z: number; capacity: number; ringGap: number; zGap: number }> = {
  external: { phase: -90, radius: 330, z: -90, capacity: 10, ringGap: 70, zGap: 26 },
  internal: { phase: 22, radius: 150, z: 24, capacity: 8, ringGap: 62, zGap: 44 },
  probe: { phase: -90, radius: 236, z: 190, capacity: 6, ringGap: 54, zGap: 46 },
};

function finiteOr(value: number, fallback: number): number {
  return Number.isFinite(value) ? value : fallback;
}

export function normalizeYaw(value: number): number {
  if (!Number.isFinite(value)) return INITIAL_TOPOLOGY_CAMERA.yaw;
  let yaw = ((value + 180) % 360 + 360) % 360 - 180;
  if (yaw === -180) yaw = 180;
  return Math.round(yaw * 100) / 100;
}

export function clampPitch(value: number): number {
  if (!Number.isFinite(value)) return INITIAL_TOPOLOGY_CAMERA.pitch;
  return Math.round(Math.min(TOPOLOGY_PITCH_MAX, Math.max(TOPOLOGY_PITCH_MIN, value)) * 100) / 100;
}

export function clampPan(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.round(Math.min(TOPOLOGY_PAN_LIMIT, Math.max(-TOPOLOGY_PAN_LIMIT, value)));
}

export function orbitCamera(camera: TopologyCamera, deltaYaw: number, deltaPitch: number): TopologyCamera {
  return {
    ...camera,
    yaw: normalizeYaw(camera.yaw + finiteOr(deltaYaw, 0)),
    pitch: clampPitch(camera.pitch + finiteOr(deltaPitch, 0)),
  };
}

export function zoomCamera(camera: TopologyCamera, factor: number): TopologyCamera {
  if (!Number.isFinite(factor) || factor <= 0) return { ...camera, zoom: clampZoom(camera.zoom) };
  return { ...camera, zoom: clampZoom(camera.zoom * factor) };
}

export function zoomCameraByStep(camera: TopologyCamera, direction: 1 | -1): TopologyCamera {
  return zoomCamera(camera, direction > 0 ? TOPOLOGY_ZOOM_STEP : 1 / TOPOLOGY_ZOOM_STEP);
}

export function panCamera(camera: TopologyCamera, dx: number, dy: number): TopologyCamera {
  return {
    ...camera,
    panX: clampPan(camera.panX + finiteOr(dx, 0)),
    panY: clampPan(camera.panY + finiteOr(dy, 0)),
  };
}

export function resetCamera(): TopologyCamera {
  return { ...INITIAL_TOPOLOGY_CAMERA };
}

export function isCameraDirty(camera: TopologyCamera): boolean {
  const initial = INITIAL_TOPOLOGY_CAMERA;
  return (
    Math.abs(camera.yaw - initial.yaw) > 0.01 ||
    Math.abs(camera.pitch - initial.pitch) > 0.01 ||
    Math.abs(camera.zoom - initial.zoom) > 0.001 ||
    Math.abs(camera.panX - initial.panX) > 0.01 ||
    Math.abs(camera.panY - initial.panY) > 0.01
  );
}

/** 画布 CSS transform：只负责缩放与 2D 平移，旋转已在投影函数里完成。 */
export function cameraTransform(camera: TopologyCamera): string {
  const zoom = Math.round(clampZoom(camera.zoom) * 1000) / 1000;
  return `translate(${finish(camera.panX)}px, ${finish(camera.panY)}px) scale(${zoom})`;
}

function finish(value: number): string {
  const safe = Math.abs(finiteOr(value, 0)) < 0.005 ? 0 : finiteOr(value, 0);
  return String(Math.round(safe * 100) / 100);
}

/** 三个分区以同心/异高轨道展开：外部外环、内部核心环、探针高空轨道。 */
export function scenePointForLane(lane: TopologyLaneKey, index: number, total: number): ScenePoint3D {
  const orbit = LANE_ORBIT[lane];
  const count = Math.max(1, Math.floor(finiteOr(total, 1)));
  const safeIndex = Math.min(count - 1, Math.max(0, Math.floor(finiteOr(index, 0))));
  const ring = Math.floor(safeIndex / orbit.capacity);
  const slot = safeIndex % orbit.capacity;
  const inRing = Math.min(orbit.capacity, count - ring * orbit.capacity);
  const angle = ((orbit.phase + (slot * 360) / Math.max(1, inRing)) * Math.PI) / 180;
  const radius = orbit.radius + ring * orbit.ringGap;
  return {
    x: Math.cos(angle) * radius,
    y: Math.sin(angle) * radius,
    z: orbit.z + ring * orbit.zGap,
  };
}

/** 垂直轴旋转（yaw）→ 俯仰（pitch）→ 透视除法，返回相对画布中心的屏幕坐标。 */
export function projectTopologyPoint(
  point: ScenePoint3D,
  camera: Pick<TopologyCamera, 'yaw' | 'pitch'>,
  width: number,
  height: number,
): ProjectedPoint {
  const w = width > 0 ? width : TOPOLOGY_FALLBACK_DIMS.width;
  const h = height > 0 ? height : TOPOLOGY_FALLBACK_DIMS.height;
  const yaw = (finiteOr(camera.yaw, INITIAL_TOPOLOGY_CAMERA.yaw) * Math.PI) / 180;
  const pitch = (finiteOr(camera.pitch, INITIAL_TOPOLOGY_CAMERA.pitch) * Math.PI) / 180;
  const fit = Math.min(1.05, Math.max(0.32, Math.min(w / TOPOLOGY_SCENE_WIDTH, h / TOPOLOGY_SCENE_HEIGHT)));
  const x1 = point.x * Math.cos(yaw) - point.y * Math.sin(yaw);
  const y1 = point.x * Math.sin(yaw) + point.y * Math.cos(yaw);
  const up = point.z * Math.cos(pitch) - y1 * Math.sin(pitch);
  const rawDepth = y1 * Math.cos(pitch) + point.z * Math.sin(pitch);
  const perspective = TOPOLOGY_CAMERA_FOCAL / Math.max(1, TOPOLOGY_CAMERA_FOCAL - Math.max(-800, Math.min(800, rawDepth)));
  return {
    x: w / 2 + x1 * perspective * fit,
    y: h / 2 - up * perspective * fit,
    depth: rawDepth * perspective,
    perspective,
  };
}

/** 旋转环（地面参考轨道）的采样折线，points 可直接写入 SVG polyline。 */
export function orbitRingPoints(
  radius: number,
  z: number,
  camera: Pick<TopologyCamera, 'yaw' | 'pitch'>,
  width: number,
  height: number,
  segments = 64,
): string {
  const steps = Math.max(8, Math.floor(segments));
  const points: string[] = [];
  for (let i = 0; i <= steps; i += 1) {
    const angle = (i / steps) * Math.PI * 2;
    const p = projectTopologyPoint({ x: Math.cos(angle) * radius, y: Math.sin(angle) * radius, z }, camera, width, height);
    points.push(`${p.x.toFixed(1)},${p.y.toFixed(1)}`);
  }
  return points.join(' ');
}

function hashKey(key: string): number {
  let hash = 2166136261;
  for (let i = 0; i < key.length; i += 1) {
    hash ^= key.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

export interface QuadraticCurve {
  d: string;
  cx: number;
  cy: number;
  midX: number;
  midY: number;
}

/** 屏幕空间二次贝塞尔：同向边按 key 稳定错开，减少重叠并保留方向箭头落点。 */
export function quadraticCurveFor(
  source: Pick<ProjectedPoint, 'x' | 'y'>,
  target: Pick<ProjectedPoint, 'x' | 'y'>,
  key: string,
): QuadraticCurve {
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const distance = Math.hypot(dx, dy);
  const sign = hashKey(key) % 2 === 0 ? 1 : -1;
  const bend = sign * Math.min(44, Math.max(16, distance * 0.16));
  const nx = distance > 0 ? -dy / distance : 0;
  const ny = distance > 0 ? dx / distance : 0;
  const cx = (source.x + target.x) / 2 + nx * bend;
  const cy = (source.y + target.y) / 2 + ny * bend;
  return {
    d: `M ${source.x.toFixed(2)} ${source.y.toFixed(2)} Q ${cx.toFixed(2)} ${cy.toFixed(2)} ${target.x.toFixed(2)} ${target.y.toFixed(2)}`,
    cx,
    cy,
    midX: (source.x + 2 * cx + target.x) / 4,
    midY: (source.y + 2 * cy + target.y) / 4,
  };
}

/** 标签锚点在世界坐标中的位置（跟着相机一起转动，保持 3D 归属感）。 */
export function sceneLabelPointForLane(lane: TopologyLaneKey): ScenePoint3D {
  if (lane === 'external') return { x: -320, y: -60, z: -170 };
  if (lane === 'internal') return { x: 0, y: 0, z: 160 };
  return { x: 270, y: 120, z: 280 };
}

export { TOPOLOGY_MAX_ZOOM, TOPOLOGY_MIN_ZOOM, TOPOLOGY_ZOOM_STEP };
