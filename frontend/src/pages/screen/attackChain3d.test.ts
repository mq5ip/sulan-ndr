import { describe, expect, it } from 'vitest';
import type { AttackChainNode } from '@/types/ops';
import {
  ATTACK_CHAIN_X_HALF, INITIAL_ATTACK_CHAIN_CAMERA, buildAttackChainScene, buildChainGatePath,
  buildChainSpinePath, chainEdgeBend, chainEdgeMidpoint, chainEdgePath, isAttackChainCameraDirty,
  sameAttackChainCamera, trimChainEdge,
} from './attackChain3d';

const phases = [
  { key: 'recon', label: '侦察', color: 'c1' },
  { key: 'initial_access', label: '初始访问', color: 'c2' },
  { key: 'execution', label: '执行', color: 'c3' },
  { key: 'unknown', label: '未知', color: 'cx' },
];
const make = (node_key: string, phase: string, order_index: number): AttackChainNode =>
  ({ node_key, label: node_key, phase, order_index } as AttackChainNode);

describe('攻击链 3D 场景几何', () => {
  it('空节点不生成虚假门环，阶段门按杀链顺序排列', () => {
    const empty = buildAttackChainScene([], phases);
    expect(empty.nodes).toEqual([]);
    expect(empty.columns).toEqual([]);
    expect(empty.byKey.size).toBe(0);
    const scene = buildAttackChainScene([
      make('b', 'recon', 2), make('a', 'recon', 1), make('dup', 'recon', 3),
      make('c', 'initial_access', 1), make('u', '其他未映射阶段', 1),
    ], phases);
    expect(scene.columns.map((c) => c.key)).toEqual(['recon', 'initial_access', 'unknown']);
    expect(scene.columns.map((c) => c.count)).toEqual([3, 1, 1]);
    expect(scene.columns.map((c) => c.x)).toEqual([-ATTACK_CHAIN_X_HALF, 0, ATTACK_CHAIN_X_HALF]);
    expect(scene.nodes.filter((n) => n.phaseKey === 'recon').map((n) => n.node.label)).toEqual(['a', 'b', 'dup']);
    // 单节点阶段位于轴心；多节点阶段真实分布在纵深/高度环上，而非二维泳道。
    expect(scene.byKey.get('c')?.point).toEqual({ x: 0, y: 0, z: 0 });
    expect(scene.columns[1].ringRadius).toBe(58);
    expect(scene.columns[0].ringRadius).toBe(118);
    const first = scene.byKey.get('a')!.point;
    expect(first.x).toBe(-480);
    expect(first.y).toBeCloseTo(0);
    expect(first.z).toBeCloseTo(-96);
    expect(scene.columns[0].titlePoint.z).toBe(152);
  });

  it('重复 node_key 保持唯一场景键，阶段可用中文标签识别', () => {
    const same = make('alert-hit', '侦察', 1);
    const scene = buildAttackChainScene([
      same, { ...make('alert-hit', 'recon', 1), id: 7 }, make('only', 'recon', 1),
    ], phases);
    expect(scene.nodes.map((n) => n.key)).toEqual(['alert-hit', 'alert-hit__1', 'only']);
    expect(scene.byKey.get('alert-hit')?.node).toBe(same);
    expect(scene.byKey.get('alert-hit__1')?.node).not.toBe(same);
    expect(scene.columns[0].label).toBe('侦察');
    expect(scene.nodes.every((n) => Number.isFinite(n.point.x + n.point.y + n.point.z))).toBe(true);
  });
});

describe('阶段门环、轴线与有向边的确定性投影', () => {
  it('门环是闭合透视折线，分段数有界；轴线支持空、单阶段和多阶段', () => {
    const gate = buildChainGatePath({ x: 20, ringRadius: 90 }, { yaw: -18, pitch: 22 }, 960, 500, 24);
    expect(gate.startsWith('M ')).toBe(true);
    expect(gate.endsWith(' Z')).toBe(true);
    expect(gate.split(' L ')).toHaveLength(24);
    expect(buildChainGatePath({ x: 0, ringRadius: 80 }, { yaw: 0, pitch: 0 }, 960, 500, 1).split(' L ')).toHaveLength(12);
    expect(buildChainGatePath({ x: 0, ringRadius: 80 }, { yaw: 0, pitch: 0 }, 960, 500, 999).split(' L ')).toHaveLength(96);
    expect(buildChainSpinePath([], { yaw: 0, pitch: 0 }, 960, 500)).toBe('');
    expect(buildChainSpinePath([{ x: 0 }], { yaw: 0, pitch: 0 }, 960, 500).startsWith('M ')).toBe(true);
    const spine = buildChainSpinePath([{ x: -100 }, { x: 0 }, { x: 100 }], { yaw: -18, pitch: 22 }, 960, 500);
    expect(spine.startsWith('M ')).toBe(true);
    expect(spine.split(' L ')).toHaveLength(3);
  });

  it('边在卡片边缘外裁切，拒绝重合或过近端点，保留方向与有限距离', () => {
    const trimmed = trimChainEdge({ x: 0, y: 0 }, { x: 300, y: 0 })!;
    expect(trimmed.start.x).toBeCloseTo(74);
    expect(trimmed.end.x).toBeCloseTo(226);
    expect(trimmed.start.y).toBe(0);
    expect(trimmed.end.y).toBe(0);
    expect(trimmed.distance).toBeCloseTo(152);
    expect(trimChainEdge({ x: 0, y: 0 }, { x: 0, y: 0 })).toBeNull();
    expect(trimChainEdge({ x: 0, y: 0 }, { x: 100, y: 0 })).toBeNull();
    expect(trimChainEdge({ x: 0, y: 0 }, { x: 180, y: 0 })).not.toBeNull();
    expect(trimChainEdge({ x: NaN, y: 0 }, { x: 300, y: 0 })).toBeNull();
  });

  it('同一索引的弯曲量稳定且奇偶分流，二次曲线中点随之偏移', () => {
    expect(chainEdgeBend(0)).toBe(12);
    expect(chainEdgeBend(1)).toBe(-16);
    expect(chainEdgeBend(2)).toBe(20);
    expect(chainEdgeBend(5)).toBe(-12);
    expect(chainEdgeBend(0)).toBe(chainEdgeBend(10));
    expect(chainEdgeBend(Number.NaN)).toBe(12);
    const straight = chainEdgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 0);
    expect(straight).toBe('M 0.0 0.0 Q 50.0 0.0, 100.0 0.0');
    const curved = chainEdgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 20);
    expect(curved).toContain('Q 50.0 20.0');
    expect(chainEdgePath({ x: 0, y: 0 }, { x: 100, y: 0 }, 999)).toContain('Q 50.0 64.0');
    expect(chainEdgePath({ x: 10, y: 10 }, { x: 10, y: 10 })).toContain(' C ');
    expect(chainEdgeMidpoint({ x: 0, y: 0 }, { x: 100, y: 0 }, 20)).toEqual({ x: 50, y: 10 });
    expect(chainEdgeMidpoint({ x: 10, y: 10 }, { x: 10, y: 10 })).toEqual({ x: 10, y: -24 });
  });

  it('相机脏判定按视觉容差，复位后视为默认', () => {
    expect(isAttackChainCameraDirty({ ...INITIAL_ATTACK_CHAIN_CAMERA })).toBe(false);
    expect(isAttackChainCameraDirty({ ...INITIAL_ATTACK_CHAIN_CAMERA, yaw: -17 })).toBe(true);
    expect(sameAttackChainCamera({ ...INITIAL_ATTACK_CHAIN_CAMERA }, { ...INITIAL_ATTACK_CHAIN_CAMERA, yaw: -18.001 })).toBe(true);
    expect(sameAttackChainCamera({ ...INITIAL_ATTACK_CHAIN_CAMERA }, { ...INITIAL_ATTACK_CHAIN_CAMERA, zoom: 1.1 })).toBe(false);
  });
});