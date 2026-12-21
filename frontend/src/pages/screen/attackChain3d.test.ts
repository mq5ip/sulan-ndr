import { describe, expect, it } from 'vitest';
import type { AttackChainNode } from '@/types/ops';
import {
  ATTACK_CHAIN_X_HALF, INITIAL_ATTACK_CHAIN_CAMERA, attackChainLayoutInsets, buildAttackChainScene,
  buildChainGatePath, buildChainSpinePath, chainEdgeBend, chainEdgeMidpoint, chainEdgePath,
  isAttackChainCameraDirty, layoutAttackChainNodes, sameAttackChainCamera, trimChainEdge,
} from './attackChain3d';
import { projectTopologyPoint } from './topology/topology3d';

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

describe('F37-01 攻击链自适应布局（真实舞台尺寸回归）', () => {
  const responsivePhases = [
    { key: 'recon', label: '侦察', color: 'c1' },
    { key: 'initial_access', label: '初始访问', color: 'c2' },
    { key: 'lateral_movement', label: '横向移动', color: 'c3' },
    { key: 'exfiltration', label: '数据外传', color: 'c4' },
  ];
  const responsiveNodes = responsivePhases.map((phase, index) => make('n' + String(index + 1), phase.key, index));
  const scene = buildAttackChainScene(responsiveNodes, responsivePhases);
  const projected = (w: number, h: number) => new Map(scene.nodes.map((n) => [n.key, projectTopologyPoint(n.point, INITIAL_ATTACK_CHAIN_CAMERA, w, h)]));

  function expectSeparatedAndInside(layout: ReturnType<typeof layoutAttackChainNodes>, w: number, h: number) {
    expect(layout.fits).toBe(true);
    const eps = 0.02;
    expect(layout.content.left).toBeGreaterThanOrEqual(layout.safe.left - eps);
    expect(layout.content.top).toBeGreaterThanOrEqual(layout.safe.top - eps);
    expect(layout.content.right).toBeLessThanOrEqual(layout.safe.right + eps);
    expect(layout.content.bottom).toBeLessThanOrEqual(layout.safe.bottom + eps);
    expect(layout.content.left).toBeGreaterThanOrEqual(0);
    expect(layout.content.right).toBeLessThanOrEqual(w);
    expect(layout.content.top).toBeGreaterThanOrEqual(0);
    expect(layout.content.bottom).toBeLessThanOrEqual(h);
    const items = [...layout.positions.values()];
    for (let i = 0; i < items.length; i++) {
      expect(Number.isFinite(items[i].x + items[i].y)).toBe(true);
      for (let j = i + 1; j < items.length; j++) {
        const dx = Math.abs(items[i].x - items[j].x);
        const dy = Math.abs(items[i].y - items[j].y);
        expect(dx >= layout.nodeWidth - eps || dy >= layout.nodeHeight - eps).toBe(true);
      }
    }
  }

  it('1024/1920 保留原透视；宽而矮/窄屏自动蛇形网格，卡片完整可见且互不重叠', () => {
    const desktop = layoutAttackChainNodes(scene, projected(913.61, 486.38), 913.61, 486.38);
    expect(desktop.mode).toBe('projected');
    expect(desktop.fits).toBe(true);
    // 1920 原始首卡距舞台边约 9.5px，小于网格水平留白 14px，但仍在舞台内且可点击。
    expect(desktop.content.left).toBeLessThan(desktop.safe.left);
    expect(desktop.content.left).toBeGreaterThan(2);
    expect(desktop.content.right).toBeLessThan(913.61 - 2);
    expect(desktop.content.top).toBeGreaterThanOrEqual(desktop.safe.top);
    expect(desktop.content.bottom).toBeLessThanOrEqual(desktop.safe.bottom);

    const laptop = layoutAttackChainNodes(scene, projected(981.06, 416.75), 981.06, 416.75);
    expect(laptop.mode).toBe('projected');
    expect(laptop.positions.get('n1')?.x).toBeCloseTo(166.3, 1);

    const cases = [
      { w: 606.41, h: 200.77, cols: 4, rows: 1 },
      { w: 735.28, h: 536.75, cols: 4, rows: 1 },
      { w: 368, h: 430.02, cols: 2, rows: 2 },
    ];
    for (const c of cases) {
      const layout = layoutAttackChainNodes(scene, projected(c.w, c.h), c.w, c.h);
      expect(layout.mode).toBe('packed');
      expect(layout.columns).toBe(c.cols);
      expect(layout.rows).toBe(c.rows);
      expect(layout.nodeWidth).toBeGreaterThanOrEqual(108);
      expect(layout.nodeHeight).toBeGreaterThanOrEqual(40);
      expectSeparatedAndInside(layout, c.w, c.h);
    }
    const narrow = layoutAttackChainNodes(scene, projected(368, 430.02), 368, 430.02);
    expect([...narrow.positions.values()].map((p) => [p.key, p.row, p.column])).toEqual([
      ['n1', 0, 0], ['n2', 0, 1], ['n3', 1, 1], ['n4', 1, 0],
    ]);
    const wideShort = layoutAttackChainNodes(scene, projected(606.41, 200.77), 606.41, 200.77);
    expect(wideShort.positions.get('n1')?.y).toBe(wideShort.positions.get('n4')?.y);
    expect(wideShort.positions.get('n1')!.x).toBeLessThan(wideShort.positions.get('n2')!.x);
  });

  it('390px 舞台仍可容纳 1–16 个节点（含同阶段多节点），不依赖缩小到不可读或裁切首卡', () => {
    for (const count of [1, 2, 3, 4, 5, 6, 8, 12, 16]) {
      const varied = Array.from({ length: count }, (_, index) => make('v' + String(index), responsivePhases[index % responsivePhases.length].key, index));
      const variedScene = buildAttackChainScene(varied, responsivePhases);
      const raw = new Map(variedScene.nodes.map((n) => [n.key, projectTopologyPoint(n.point, INITIAL_ATTACK_CHAIN_CAMERA, 368, 430.02)]));
      const layout = layoutAttackChainNodes(variedScene, raw, 368, 430.02);
      // 单节点在原相机下本来就在安全区，可继续保留透视；其余在 368px 舞台才触发 packed。
      if (count > 1) expect(layout.mode).toBe('packed');
      expect(layout.nodeWidth).toBeGreaterThanOrEqual(108);
      expect(layout.nodeHeight).toBeGreaterThanOrEqual(40);
      expectSeparatedAndInside(layout, 368, 430.02);
      expect(layout.content.top).toBeGreaterThanOrEqual(attackChainLayoutInsets(368, 430.02).top);
    }
  });
});
