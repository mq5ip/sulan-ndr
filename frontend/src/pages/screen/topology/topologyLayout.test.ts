import { describe, expect, it } from 'vitest';
import type { TopologyEdge, TopologyNode } from '@/types/screen';
import {
  CARD_HEIGHT,
  CARD_WIDTH,
  DEFAULT_LANE_LIMIT,
  GRAPH_MIN_HEIGHT,
  GRAPH_WIDTH,
  LANE_ORDER,
  assetIdFromNode,
  compareLaneNodes,
  computeTopologyLayout,
  edgeKeyOf,
  edgeWidthFor,
  laneOfNode,
  nodeAccent,
  nodeDisplayName,
  nodeKindLabel,
  nodeSecondaryText,
  nodeSeverity,
} from './topologyLayout';

function n(id: string, extra: Partial<TopologyNode> = {}): TopologyNode {
  return { id, kind: 'ip', label: id, alert_count: 0, ...extra } as TopologyNode;
}

function e(source: string, target: string, extra: Partial<TopologyEdge> = {}): TopologyEdge {
  return { source, target, bytes: 1000, packets: 10, flows: 1, alert_count: 0, ...extra } as TopologyEdge;
}

interface ParsedPath {
  sx: number; sy: number; c1x: number; c1y: number; c2x: number; c2y: number; ex: number; ey: number;
}

function parsePath(d: string): ParsedPath {
  const m = /^M (-?[\d.]+) (-?[\d.]+) C (-?[\d.]+) (-?[\d.]+), (-?[\d.]+) (-?[\d.]+), (-?[\d.]+) (-?[\d.]+)$/.exec(d);
  if (!m) throw new Error('unexpected path: ' + d);
  const v = m.slice(1).map(Number);
  return { sx: v[0], sy: v[1], c1x: v[2], c1y: v[3], c2x: v[4], c2y: v[5], ex: v[6], ey: v[7] };
}

describe('topologyLayout 分层归类', () => {
  it('探针/内部资产/外部端点各归其栏，未知类型不臆造为内部', () => {
    expect(laneOfNode(n('probe:p', { kind: 'probe', is_internal: true }))).toBe('probe');
    expect(laneOfNode(n('asset:a', { kind: 'asset' }))).toBe('internal');
    expect(laneOfNode(n('ip:in', { is_internal: true }))).toBe('internal');
    expect(laneOfNode(n('ip:out', { is_internal: false }))).toBe('external');
    expect(laneOfNode(n('ip:unknown'))).toBe('external');
    expect(LANE_ORDER).toEqual(['external', 'internal', 'probe']);
  });

  it('空数据仍输出三条泳道与可用的最小画布', () => {
    const layout = computeTopologyLayout([], []);
    expect(layout.lanes.map((l) => l.key)).toEqual(['external', 'internal', 'probe']);
    expect(layout.nodes).toEqual([]);
    expect(layout.edges).toEqual([]);
    expect(layout.lanes.every((l) => l.totalCount === 0 && l.hiddenCount === 0 && l.nodes.length === 0)).toBe(true);
    expect(layout.width).toBe(GRAPH_WIDTH);
    expect(layout.height).toBeGreaterThanOrEqual(GRAPH_MIN_HEIGHT);
    expect(layout.hiddenNodeCount).toBe(0);
    expect(layout.fitHeight).toBeGreaterThanOrEqual(GRAPH_MIN_HEIGHT);
  });

  it('节点按告警 → 风险分 → 重要度 → 流量 → id 排序', () => {
    const traffic = new Map<string, number>([['ip:g', 100], ['ip:h', 10]]);
    const t = (id: string) => traffic.get(id) ?? 0;
    const alert2 = n('a', { alert_count: 2 });
    const alert3 = n('b', { alert_count: 3 });
    expect(compareLaneNodes(alert2, alert3, t)).toBeGreaterThan(0);
    expect(compareLaneNodes(n('c', { risk_score: 80 }), n('d', { risk_score: 50 }), t)).toBeLessThan(0);
    expect(compareLaneNodes(n('e', { importance: 5 }), n('f', { importance: 1 }), t)).toBeLessThan(0);
    expect(compareLaneNodes(n('ip:g'), n('ip:h'), t)).toBeLessThan(0);
    expect(compareLaneNodes(n('ip:i'), n('ip:j'), t)).toBeLessThan(0);
    expect(compareLaneNodes(n('ip:i'), n('ip:i'), t)).toBe(0);
  });

  it('默认每栏限流并保留 hiddenCount/totalCount，展开后全部可见且 fitHeight 不漂移', () => {
    const nodes: TopologyNode[] = [];
    for (let i = 0; i < 8; i += 1) nodes.push(n(`x${i}`, { alert_count: i }));
    for (let i = 0; i < 7; i += 1) nodes.push(n(`i${i}`, { alert_count: i, is_internal: true }));
    for (let i = 0; i < 5; i += 1) nodes.push(n(`p${i}`, { alert_count: i, kind: 'probe' }));

    const collapsed = computeTopologyLayout(nodes, []);
    const ext = collapsed.lanes.find((l) => l.key === 'external')!;
    const int = collapsed.lanes.find((l) => l.key === 'internal')!;
    const probe = collapsed.lanes.find((l) => l.key === 'probe')!;
    expect(DEFAULT_LANE_LIMIT).toEqual({ external: 6, internal: 6, probe: 4 });
    expect(ext.nodes.map((x) => x.node.id)).toEqual(['x7', 'x6', 'x5', 'x4', 'x3', 'x2']);
    expect(ext.totalCount).toBe(8);
    expect(ext.hiddenCount).toBe(2);
    expect(int.nodes.map((x) => x.node.id)).toEqual(['i6', 'i5', 'i4', 'i3', 'i2', 'i1']);
    expect(int.totalCount).toBe(7);
    expect(int.hiddenCount).toBe(1);
    expect(probe.nodes.map((x) => x.node.id)).toEqual(['p4', 'p3', 'p2', 'p1']);
    expect(probe.totalCount).toBe(5);
    expect(probe.hiddenCount).toBe(1);
    expect(collapsed.nodes).toHaveLength(16);
    expect(collapsed.totalNodeCount).toBe(20);
    expect(collapsed.hiddenNodeCount).toBe(4);
    expect(collapsed.nodeById.has('x0')).toBe(false);

    const expanded = computeTopologyLayout(nodes, [], { expanded: ['external', 'internal', 'probe'] });
    expect(expanded.nodes).toHaveLength(20);
    expect(expanded.hiddenNodeCount).toBe(0);
    expect(expanded.lanes.every((l) => l.hiddenCount === 0)).toBe(true);
    expect(expanded.lanes.map((l) => l.nodes.length)).toEqual([8, 7, 5]);
    expect(expanded.fitHeight).toBe(collapsed.fitHeight);
    expect(expanded.height).toBeGreaterThan(collapsed.height);
  });

  it('仅展开指定栏，其余栏保持折叠', () => {
    const nodes: TopologyNode[] = [];
    for (let i = 0; i < 9; i += 1) nodes.push(n(`x${i}`, { alert_count: i }));
    for (let i = 0; i < 7; i += 1) nodes.push(n(`i${i}`, { alert_count: i, is_internal: true }));
    const layout = computeTopologyLayout(nodes, [], { expanded: ['external'] });
    const ext = layout.lanes.find((l) => l.key === 'external')!;
    const int = layout.lanes.find((l) => l.key === 'internal')!;
    expect(ext.nodes).toHaveLength(9);
    expect(ext.hiddenCount).toBe(0);
    expect(int.nodes).toHaveLength(6);
    expect(int.hiddenCount).toBe(1);
    expect(layout.hiddenNodeCount).toBe(1);
  });
});

describe('topologyLayout 连线与几何', () => {
  const ext1 = n('ext:1', { alert_count: 5, label: '外部扫描源' });
  const ext2 = n('ext:2', { label: '外部下载端' });
  const int1 = n('int:1', { kind: 'asset', label: '核心数据库', is_internal: true });
  const int2 = n('int:2', { label: '办公终端', is_internal: true });
  const probe1 = n('probe:1', { kind: 'probe', label: '核心探针' });
  const nodes = [ext1, ext2, int1, int2, probe1];
  const edges = [
    e('ext:1', 'int:1', { bytes: 5_000_000, alert_count: 7, severity: 'high' }),
    e('probe:1', 'int:1', { bytes: 40_000_000 }),
    e('int:1', 'ext:2', { bytes: 800_000 }),
    e('int:1', 'int:2', { bytes: 120_000 }),
  ];
  const layout = computeTopologyLayout(nodes, edges);

  it('跨栏：源在右出、目的在左入（自左向右），反向访问则左出右入；箭头终点是目的节点边界', () => {
    const rightward = layout.edges.find((x) => x.key === 'ext:1->int:1')!;
    const s = layout.nodeById.get('ext:1')!;
    const t = layout.nodeById.get('int:1')!;
    const p = parsePath(rightward.d);
    expect(p.sx).toBeCloseTo(s.x + s.width, 5);
    expect(p.sy).toBeGreaterThanOrEqual(s.y);
    expect(p.sy).toBeLessThanOrEqual(s.y + s.height);
    expect(p.ex).toBeCloseTo(t.x, 5);
    expect(p.ey).toBeGreaterThanOrEqual(t.y);
    expect(p.ey).toBeLessThanOrEqual(t.y + t.height);
    expect(rightward.sourceLane).toBe('external');
    expect(rightward.targetLane).toBe('internal');
    expect(rightward.sameLane).toBe(false);

    const leftward = layout.edges.find((x) => x.key === 'probe:1->int:1')!;
    const ps = layout.nodeById.get('probe:1')!;
    const pt = layout.nodeById.get('int:1')!;
    const lp = parsePath(leftward.d);
    expect(lp.sx).toBeCloseTo(ps.x, 5);
    expect(lp.ex).toBeCloseTo(pt.x + pt.width, 5);
    expect(lp.sy).toBeGreaterThanOrEqual(ps.y);
    expect(lp.sy).toBeLessThanOrEqual(ps.y + ps.height);

    const back = layout.edges.find((x) => x.key === 'int:1->ext:2')!;
    const bp = parsePath(back.d);
    const bs = layout.nodeById.get('int:1')!;
    const bt = layout.nodeById.get('ext:2')!;
    expect(bp.sx).toBeCloseTo(bs.x, 5);
    expect(bp.ex).toBeCloseTo(bt.x + bt.width, 5);
  });

  it('同栏连线从两节点右侧出入并向右鼓出，不压住卡片文字', () => {
    const same = layout.edges.find((x) => x.key === 'int:1->int:2')!;
    const s = layout.nodeById.get('int:1')!;
    const t = layout.nodeById.get('int:2')!;
    expect(same.sameLane).toBe(true);
    const p = parsePath(same.d);
    expect(p.sx).toBeCloseTo(s.x + s.width, 5);
    expect(p.ex).toBeCloseTo(t.x + t.width, 5);
    expect(p.c1x).toBeGreaterThan(p.sx);
    expect(p.c2x).toBeGreaterThan(p.ex);
    expect(same.midX).toBeGreaterThan(s.x + s.width);
  });

  it('多条连线共享同一节点时锚点沿边均匀分布、不重叠、不越出节点', () => {
    const fan = computeTopologyLayout(
      [n('ext:a'), n('ext:b'), n('ext:c'), int1],
      [e('ext:a', 'int:1'), e('ext:b', 'int:1'), e('ext:c', 'int:1')],
    );
    const ys = fan.edges.map((x) => parsePath(x.d).ey).sort((a, b) => a - b);
    expect(new Set(ys).size).toBe(3);
    const target = fan.nodeById.get('int:1')!;
    for (const y of ys) {
      expect(y).toBeGreaterThan(target.y);
      expect(y).toBeLessThan(target.y + target.height);
    }
  });

  it('重复边取 bytes 最大、自环与悬空边跳过、未知端点不出现在布局中', () => {
    const dedup = computeTopologyLayout([ext1, int1], [
      e('ext:1', 'int:1', { bytes: 10, alert_count: 0 }),
      e('ext:1', 'int:1', { bytes: 999, alert_count: 3 }),
      e('ext:1', 'ext:1', { bytes: 5 }),
      e('ext:1', 'missing:1', { bytes: 9999 }),
    ]);
    expect(dedup.edges).toHaveLength(1);
    expect(dedup.edges[0].edge.bytes).toBe(999);
    expect(dedup.edges[0].risky).toBe(true);
    expect(edgeKeyOf({ source: 'a', target: 'b' })).toBe('a->b');
    expect(edgeKeyOf(dedup.edges[0])).toBe('ext:1->int:1');
  });

  it('重复节点 id 仅保留首个，折叠隐藏节点上的连线不绘制', () => {
    const dup = computeTopologyLayout(
      [n('ext:a', { label: '首个' }), n('ext:a', { label: '重复' }), int1],
      [e('ext:a', 'int:1')],
    );
    expect(dup.nodes).toHaveLength(2);
    expect(dup.totalNodeCount).toBe(2);
    const first = dup.nodeById.get('ext:a')!;
    expect(first.node.label).toBe('首个');

    const hidden = computeTopologyLayout(
      [n('ext:a', { alert_count: 9 }), n('ext:b', { alert_count: 1 }), int1],
      [e('ext:a', 'int:1'), e('ext:b', 'int:1')],
      { limits: { external: 1 } },
    );
    expect(hidden.nodeById.has('ext:b')).toBe(false);
    expect(hidden.edges.map((x) => x.key)).toEqual(['ext:a->int:1']);
  });

  it('所有节点矩形互不重叠且落在所属泳道内，中点在画布内有界', () => {
    const all = computeTopologyLayout(nodes, edges);
    for (const ln of all.nodes) {
      const lane = all.lanes.find((l) => l.key === ln.lane)!;
      expect(ln.x).toBeGreaterThanOrEqual(lane.x);
      expect(ln.x + ln.width).toBeLessThanOrEqual(lane.x + lane.width);
      expect(ln.y).toBeGreaterThanOrEqual(lane.y);
      expect(ln.y + ln.height).toBeLessThanOrEqual(lane.y + lane.height);
      expect(ln.width).toBe(CARD_WIDTH);
      expect(ln.height).toBe(CARD_HEIGHT);
      for (const other of all.nodes) {
        if (other === ln) continue;
        const overlap = ln.x < other.x + other.width && ln.x + ln.width > other.x && ln.y < other.y + other.height && ln.y + ln.height > other.y;
        expect(overlap).toBe(false);
      }
    }
    expect(all.lanes.reduce((sum, l) => sum + l.nodes.length, 0)).toBe(all.nodes.length);
    for (const le of all.edges) {
      expect(Number.isFinite(le.midX)).toBe(true);
      expect(Number.isFinite(le.midY)).toBe(true);
      expect(le.midX).toBeGreaterThan(0);
      expect(le.midX).toBeLessThan(all.width);
      expect(le.midY).toBeGreaterThan(0);
      expect(le.midY).toBeLessThan(all.height);
    }
  });

  it('连线随流量增粗，涉警关系额外加粗且标明 risky', () => {
    const small = edgeWidthFor({ bytes: 0, alert_count: 0 });
    const mid = edgeWidthFor({ bytes: 1_000, alert_count: 0 });
    const big = edgeWidthFor({ bytes: 1_000_000, alert_count: 0 });
    expect(mid).toBeGreaterThan(small);
    expect(big).toBeGreaterThan(mid);
    const risky = edgeWidthFor({ bytes: 1_000, alert_count: 2 });
    expect(risky).toBeGreaterThan(small);
    expect(edgeWidthFor({ bytes: 0, alert_count: 0 })).toBeGreaterThan(0);
    expect(edgeWidthFor({ bytes: Number.NaN, alert_count: 0 })).toBeGreaterThan(0);
    expect(edgeWidthFor({ bytes: Number.MAX_SAFE_INTEGER, alert_count: 0 })).toBeLessThanOrEqual(3.8);
    expect(edgeWidthFor({ bytes: Number.MAX_SAFE_INTEGER, alert_count: 1 })).toBeLessThanOrEqual(4.4);
    expect(small).toBeLessThan(edgeWidthFor({ bytes: 5_000_000, alert_count: 0 }));
  });
});

describe('topologyLayout 节点语义', () => {
  it('风险等级：risk_level 优先，否则按告警数分档，无告警返回 null', () => {
    expect(nodeSeverity(n('a', { alert_count: 1 }))).toBe('medium');
    expect(nodeSeverity(n('a', { alert_count: 3 }))).toBe('high');
    expect(nodeSeverity(n('a', { alert_count: 10 }))).toBe('critical');
    expect(nodeSeverity(n('a'))).toBeNull();
    expect(nodeSeverity(n('a', { alert_count: 1, risk_level: 'critical' }))).toBe('critical');
    expect(nodeSeverity(n('a', { alert_count: 0, risk_level: 'high' }))).toBe('high');
    expect(nodeSeverity(n('a', { alert_count: 3, risk_level: 'not-a-level' }))).toBe('high');
    expect(nodeAccent(n('a', { alert_count: 10 }))).toBe('var(--tj-sev-critical)');
  });

  it('非涉警节点按栏使用类型色，三栏强调色互不相同', () => {
    const colors = [nodeAccent(n('ext')), nodeAccent(n('int', { is_internal: true })), nodeAccent(n('probe:p', { kind: 'probe' }))];
    expect(new Set(colors).size).toBe(3);
    expect(colors[1]).toBe('var(--tj-cyan-500)');
    expect(colors[2]).toBe('var(--tj-gold-500)');
  });

  it('资产 id 仅从 asset: 前缀解析，IP 节点不下钻资产', () => {
    expect(assetIdFromNode(n('asset:db-01', { kind: 'asset' }))).toBe('db-01');
    expect(assetIdFromNode(n('asset:', { kind: 'asset' }))).toBeNull();
    expect(assetIdFromNode(n('ip:10.0.0.1'))).toBeNull();
    expect(assetIdFromNode(n('asset:x', { kind: 'ip' }))).toBeNull();
  });

  it('节点标题/副标题/类型标签去重且不臆造', () => {
    const asset = n('asset:db-01', { kind: 'asset', label: '核心数据库', ip: '10.10.1.5', hostname: 'db-01', is_internal: true });
    expect(nodeKindLabel(asset)).toBe('内部资产');
    expect(nodeDisplayName(asset)).toBe('核心数据库');
    expect(nodeSecondaryText(asset)).toBe('10.10.1.5');
    expect(nodeKindLabel(n('probe:p', { kind: 'probe' }))).toBe('采集探针');
    expect(nodeKindLabel(n('ip:out'))).toBe('外部节点');
    expect(nodeKindLabel(n('ip:in', { is_internal: true }))).toBe('内部节点');
    expect(nodeDisplayName(n('ip:x', { label: '', ip: '1.2.3.4' }))).toBe('1.2.3.4');
    expect(nodeSecondaryText(n('ip:x', { label: '1.2.3.4', ip: '1.2.3.4', hostname: 'h.example' }))).toBe('h.example');
    expect(nodeSecondaryText(n('ip:y'))).toBe('外部节点');
    expect(nodeKindLabel(n('ip:z', { kind: 'weird' }))).toBe('外部节点');
  });
});
