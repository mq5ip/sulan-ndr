/**
 * 攻击链 3D 路径的纯几何层（零额外依赖）。
 * 与需求5拓扑共用 TopologyCamera、轨道/缩放/平移与透视投影；
 * 此处仅负责 Kill Chain 阶段门、节点环与方向边的确定性布局。
 */
import type { AttackChainNode } from '@/types/ops';
import { projectTopologyPoint, type ProjectedPoint, type ScenePoint3D, type TopologyCamera } from './topology/topology3d';

export interface AttackChainPhaseDef { key: string; label: string; color: string }

export interface ChainSceneNode {
  key: string;
  node: AttackChainNode;
  phaseKey: string;
  column: number;
  row: number;
  point: ScenePoint3D;
}

export interface ChainSceneColumn {
  key: string;
  label: string;
  color: string;
  count: number;
  x: number;
  ringRadius: number;
  titlePoint: ScenePoint3D;
}

export interface ChainScene {
  nodes: ChainSceneNode[];
  byKey: Map<string, ChainSceneNode>;
  columns: ChainSceneColumn[];
}

/** 透视相机沿用 t1 的共享基础，初始视角改为面向横向阶段走廊。 */
export const INITIAL_ATTACK_CHAIN_CAMERA: Readonly<TopologyCamera> = Object.freeze({
  yaw: -18,
  pitch: 22,
  zoom: 1,
  panX: 0,
  panY: 0,
});
export const ATTACK_CHAIN_NODE_W = 138;
export const ATTACK_CHAIN_NODE_H = 48;
export const ATTACK_CHAIN_FALLBACK = { width: 960, height: 500 } as const;
export const ATTACK_CHAIN_X_HALF = 480;

export function sameAttackChainCamera(a: TopologyCamera, b: TopologyCamera): boolean {
  return (
    Math.abs(a.yaw - b.yaw) < 0.01 &&
    Math.abs(a.pitch - b.pitch) < 0.01 &&
    Math.abs(a.zoom - b.zoom) < 0.001 &&
    Math.abs(a.panX - b.panX) < 0.01 &&
    Math.abs(a.panY - b.panY) < 0.01
  );
}

export function isAttackChainCameraDirty(camera: TopologyCamera): boolean {
  return !sameAttackChainCamera(camera, INITIAL_ATTACK_CHAIN_CAMERA);
}

function phaseKeyOf(phase: string | null | undefined, phases: readonly AttackChainPhaseDef[]): string {
  if (!phase) return 'unknown';
  const found = phases.find((p) => p.key === phase || p.label === phase);
  return found?.key ?? 'unknown';
}

function finiteNumber(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/**
 * 每一次命中的 Kill Chain 阶段是一道垂直于阶段轴的 3D 门环；
 * 节点按顺序分布在门环的纵深/高度平面内。单节点置于轴心，避免假的三维散点。
 * 节点 key 去重规则与原二维图保持一致（重复 node_key 追加 __N）。
 */
export function buildAttackChainScene(
  nodes: readonly AttackChainNode[],
  phases: readonly AttackChainPhaseDef[],
): ChainScene {
  const groups = new Map<string, AttackChainNode[]>();
  for (const node of nodes) {
    const pk = phaseKeyOf(node.phase, phases);
    const list = groups.get(pk);
    if (list) list.push(node);
    else groups.set(pk, [node]);
  }
  const active = phases.filter((p) => (groups.get(p.key)?.length ?? 0) > 0);
  const columns: ChainSceneColumn[] = [];
  const sceneNodes: ChainSceneNode[] = [];
  const byKey = new Map<string, ChainSceneNode>();
  const seen = new Map<string, number>();
  const nCols = active.length;
  active.forEach((phase, ci) => {
    const list = [...(groups.get(phase.key) ?? [])].sort(
      (a, b) => (finiteNumber(a.order_index) ?? finiteNumber(a.id) ?? 0) - (finiteNumber(b.order_index) ?? finiteNumber(b.id) ?? 0),
    );
    const count = list.length;
    const x = nCols <= 1 ? 0 : Math.round(-ATTACK_CHAIN_X_HALF + (ci * ATTACK_CHAIN_X_HALF * 2) / (nCols - 1));
    const radius = count <= 1 ? 0 : 52 + Math.min(4, count - 1) * 22;
    const ringRadius = count <= 1 ? 58 : radius + 22;
    columns.push({ key: phase.key, label: phase.label, color: phase.color, count, x, ringRadius, titlePoint: { x, y: 0, z: ringRadius + 34 } });
    list.forEach((node, ri) => {
      const base = node.node_key || 'node-' + String(node.id ?? sceneNodes.length);
      const dup = seen.get(base) ?? 0;
      seen.set(base, dup + 1);
      const key = dup === 0 ? base : base + '__' + String(dup);
      const angle = count <= 1 ? 0 : ((-90 + (ri * 360) / count) * Math.PI) / 180;
      const point: ScenePoint3D = count <= 1
        ? { x, y: 0, z: 0 }
        : { x, y: Math.round(Math.cos(angle) * radius * 100) / 100, z: Math.round(Math.sin(angle) * radius * 100) / 100 };
      const item: ChainSceneNode = { key, node, phaseKey: phase.key, column: ci, row: ri, point };
      sceneNodes.push(item);
      byKey.set(key, item);
    });
  });
  return { nodes: sceneNodes, byKey, columns };
}

/** 阶段门环在当前相机/视口下的闭合透视折线，可直接作为 SVG path。 */
export function buildChainGatePath(
  column: Pick<ChainSceneColumn, 'x' | 'ringRadius'>,
  camera: Pick<TopologyCamera, 'yaw' | 'pitch'>,
  width: number,
  height: number,
  segments = 48,
): string {
  const n = Math.max(12, Math.min(96, Math.floor(finiteNumber(segments) ?? 48)));
  let d = '';
  for (let i = 0; i < n; i++) {
    const angle = (i * Math.PI * 2) / n;
    const p = projectTopologyPoint({ x: column.x, y: Math.cos(angle) * column.ringRadius, z: Math.sin(angle) * column.ringRadius }, camera, width, height);
    d += (i === 0 ? 'M ' : ' L ') + p.x.toFixed(1) + ' ' + p.y.toFixed(1);
  }
  return d + ' Z';
}

/** 阶段轴（虚线脊柱），给出从左到右推进方向的空间基准。 */
export function buildChainSpinePath(
  columns: readonly Pick<ChainSceneColumn, 'x'>[],
  camera: Pick<TopologyCamera, 'yaw' | 'pitch'>,
  width: number,
  height: number,
): string {
  if (columns.length === 0) return '';
  return columns.map((c, i) => {
    const p = projectTopologyPoint({ x: c.x, y: 0, z: 0 }, camera, width, height);
    return (i === 0 ? 'M ' : ' L ') + p.x.toFixed(1) + ' ' + p.y.toFixed(1);
  }).join('');
}

/**
 * 把连接线从节点中心裁到卡片矩形边缘，避免箭头被终点卡片遮住。
 * 返回 null 表示卡片几乎重叠，调用方应改用环回路径。
 */
export function trimChainEdge(
  source: Pick<ProjectedPoint, 'x' | 'y'>,
  target: Pick<ProjectedPoint, 'x' | 'y'>,
  width = ATTACK_CHAIN_NODE_W,
  height = ATTACK_CHAIN_NODE_H,
  padding = 3,
): { start: { x: number; y: number }; end: { x: number; y: number }; distance: number } | null {
  const dx = target.x - source.x;
  const dy = target.y - source.y;
  const distance = Math.hypot(dx, dy);
  if (!Number.isFinite(distance) || distance < 1) return null;
  const ux = dx / distance;
  const uy = dy / distance;
  const halfW = width / 2 + padding;
  const halfH = height / 2 + padding;
  const reach = (vx: number, vy: number) => Math.min(vx > 0.0001 ? halfW / vx : Infinity, vy > 0.0001 ? halfH / vy : Infinity);
  const from = reach(Math.abs(ux), Math.abs(uy));
  const to = reach(Math.abs(ux), Math.abs(uy));
  if (!Number.isFinite(from) || !Number.isFinite(to) || from + to + 4 >= distance) {
    if (distance < Math.min(width, height) * 0.72) return null;
  }
  const startReach = from + 2;
  const endReach = to + 2;
  if (startReach + endReach >= distance) return null;
  return {
    start: { x: source.x + ux * startReach, y: source.y + uy * startReach },
    end: { x: target.x - ux * endReach, y: target.y - uy * endReach },
    distance: distance - startReach - endReach,
  };
}

/** 确定性弯曲量：同一对端点的曲线在缩放/重投影后不会跳变，奇偶索引向两侧分流。 */
export function chainEdgeBend(index: number): number {
  const i = Math.abs(Math.floor(finiteNumber(index) ?? 0));
  const sign = i % 2 === 0 ? 1 : -1;
  return sign * (12 + (i % 5) * 4);
}

export function chainEdgePath(
  a: { x: number; y: number },
  b: { x: number; y: number },
  bend = 0,
): string {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const length = Math.hypot(dx, dy);
  if (!Number.isFinite(length) || length < 1) {
    const loop = 46;
    return 'M ' + (a.x - 18) + ' ' + (a.y - 24) + ' C ' + (a.x - loop) + ' ' + (a.y - loop * 1.7) + ', ' + (a.x + loop) + ' ' + (a.y - loop * 1.7) + ', ' + (a.x + 18) + ' ' + (a.y - 24);
  }
  const bendValue = Number.isFinite(bend) ? Math.max(-64, Math.min(64, bend)) : 0;
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const cx = mx - (dy / length) * bendValue;
  const cy = my + (dx / length) * bendValue;
  return 'M ' + a.x.toFixed(1) + ' ' + a.y.toFixed(1) + ' Q ' + cx.toFixed(1) + ' ' + cy.toFixed(1) + ', ' + b.x.toFixed(1) + ' ' + b.y.toFixed(1);
}

/** 沿二次曲线的中点，用于给选中关系放置近端标签或粒子。 */
export function chainEdgeMidpoint(a: { x: number; y: number }, b: { x: number; y: number }, bend = 0): { x: number; y: number } {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const length = Math.hypot(dx, dy);
  if (!Number.isFinite(length) || length < 1) return { x: a.x, y: a.y - 34 };
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const bendValue = Number.isFinite(bend) ? Math.max(-64, Math.min(64, bend)) : 0;
  return { x: mx - (dy / length) * bendValue * 0.5, y: my + (dx / length) * bendValue * 0.5 };
}
