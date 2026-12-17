import { describe, expect, it } from 'vitest';
import type { TopologyEdge, TopologyNode } from '@/types/screen';
import { RELATION_META } from './topologyLayout';
import {
  UNATTRIBUTED_PROBE_LABEL,
  edgeProbeAttribution,
  neighborsOfNode,
  nodeCardDetail,
  nodeZoneTag,
  probeAttributionSummary,
  relationOfEdge,
  searchHaystack,
  searchTopology,
} from './topologyInsights';

type NodeExtra = Partial<TopologyNode>;
type EdgeExtra = Partial<TopologyEdge>;

function node(id: string, kind: TopologyNode['kind'], extra: NodeExtra = {}): TopologyNode {
  return { id, kind, label: id, alert_count: 0, ...extra };
}
function edge(source: string, target: string, extra: EdgeExtra = {}): TopologyEdge {
  return { source, target, bytes: 100, packets: 10, flows: 1, alert_count: 0, ...extra };
}
function indexOf(nodes: TopologyNode[]): Map<string, TopologyNode> {
  return new Map(nodes.map((n) => [n.id, n]));
}

// 与页面测试相同形状的夹具：外网端点、内部资产、单探针
const EXT_A = 'ip:203.0.113.9';
const EXT_B = 'ip:198.51.100.7';
const INT_DB = 'asset:db-01';
const INT_WS = 'ip:10.10.2.20';
const PROBE = 'probe:p1';
const P2 = 'probe:p2';

const NODES: TopologyNode[] = [
  node(EXT_A, 'ip', { label: '203.0.113.9', ip: '203.0.113.9', hostname: 'scanner.example', alert_count: 9, is_internal: false }),
  node(EXT_B, 'ip', { label: '198.51.100.7', ip: '198.51.100.7', is_internal: false }),
  node(INT_DB, 'asset', { label: '核心数据库', ip: '10.10.1.5', hostname: 'db-01', device_type: 'database', alert_count: 4, is_internal: true }),
  node(INT_WS, 'ip', { label: '办公终端', ip: '10.10.2.20', is_internal: true }),
  node(PROBE, 'probe', { label: '核心探针', ip: '10.10.0.9', is_internal: true }),
];

const E_RISK = edge(EXT_A, INT_DB, { bytes: 5_000_000, flows: 20, alert_count: 7 });
const E_DNS = edge(INT_WS, EXT_B, { bytes: 800_000, flows: 12 });
const E_PROBE = edge(PROBE, INT_DB, { bytes: 40_000_000, flows: 600 });
const E_BACK = edge(INT_DB, INT_WS, { bytes: 120_000, flows: 8 });
const EDGES = [E_RISK, E_DNS, E_PROBE, E_BACK];

const byId = indexOf(NODES);
const ids = (nodes: TopologyNode[]) => nodes.map((n) => n.id).sort();

describe('topologyInsights 探针归属', () => {
  it('仅端点本身是采集探针时可归属，并区分来源探针 / 目的探针 / 双端探针', () => {
    const nodes = indexOf([...NODES, node(P2, 'probe', { label: '旁路探针', ip: '10.10.0.10' })]);

    const source = edgeProbeAttribution(E_PROBE, nodes);
    expect(source).toMatchObject({
      status: 'probe-endpoint', attributed: true, probeIds: [PROBE], probeNames: ['核心探针'],
      label: '核心探针', detail: '来源探针 · 核心探针',
    });

    const target = edgeProbeAttribution(edge(INT_DB, P2), nodes);
    expect(target).toMatchObject({
      status: 'probe-endpoint', attributed: true, probeIds: [P2], label: '旁路探针', detail: '目的探针 · 旁路探针',
    });

    const both = edgeProbeAttribution(edge(PROBE, P2), nodes);
    expect(both.attributed).toBe(true);
    expect(both.probeIds).toEqual([PROBE, P2]);
    expect(both.label).toBe('核心探针 → 旁路探针');
    expect(both.detail).toBe('来源探针 核心探针 → 目的探针 旁路探针');
  });

  it('非探针端点的关系一律未提供归属，即使全图只有一条探针也不推断', () => {
    const onlyOneProbe = indexOf(NODES.filter((n) => n.id !== P2));
    expect(onlyOneProbe.size).toBe(5);
    const attr = edgeProbeAttribution(E_RISK, onlyOneProbe);
    expect(attr).toEqual({
      status: 'unattributed', attributed: false, probeIds: [], probeNames: [],
      label: UNATTRIBUTED_PROBE_LABEL, detail: UNATTRIBUTED_PROBE_LABEL,
    });
    expect(attr.label).toBe('未提供探针归属');
    // 缺端点的边同样不能归属
    expect(edgeProbeAttribution(edge('ghost:1', 'ghost:2'), byId).status).toBe('unattributed');
    expect(edgeProbeAttribution(edge(PROBE, 'ghost:2'), byId).status).toBe('unattributed');
    expect(edgeProbeAttribution(edge(PROBE, PROBE), byId).status).toBe('probe-endpoint');
  });

  it('汇总当前关系集合：可直接归属 / 未提供归属的条数与可确认探针名', () => {
    const nodes = indexOf([...NODES, node(P2, 'probe', { label: '旁路探针', ip: '10.10.0.10' })]);
    const summary = probeAttributionSummary(
      [E_RISK, E_PROBE, edge(INT_DB, P2), edge(P2, PROBE), E_BACK],
      nodes,
    );
    expect(summary.total).toBe(5);
    expect(summary.attributed).toBe(3);
    expect(summary.unattributed).toBe(2);
    expect([...summary.probes].sort()).toEqual(['旁路探针', '核心探针'].sort());
    expect(probeAttributionSummary([], byId)).toEqual({ total: 0, attributed: 0, unattributed: 0, probes: [] });
  });
});

describe('topologyInsights 节点关联关系', () => {
  it('列出全部直接关联：方向、对端、关系类型、探针归属，按告警→流量→key 排序', () => {
    const rows = neighborsOfNode(INT_DB, EDGES, byId);
    expect(rows).toHaveLength(3);
    // 告警优先：EXT_A → INT_DB（alert 7）排最前；其余按字节 40MB 探针、120KB 东西向
    expect(rows.map((r) => r.key)).toEqual([EXT_A + '->' + INT_DB, PROBE + '->' + INT_DB, INT_DB + '->' + INT_WS]);
    expect(rows[0]).toMatchObject({ direction: 'incoming', peer: expect.objectContaining({ id: EXT_A }), relation: 'inbound', relationLabel: RELATION_META.inbound.label });
    expect(rows[0].probe.attributed).toBe(false);
    expect(rows[0].probe.label).toBe('未提供探针归属');
    expect(rows[1]).toMatchObject({ direction: 'incoming', relation: 'probe', peer: expect.objectContaining({ id: PROBE }) });
    expect(rows[1].probe.attributed).toBe(true);
    expect(rows[1].probe.label).toBe('核心探针');
    expect(rows[2]).toMatchObject({ direction: 'outgoing', relation: 'lateral', peer: expect.objectContaining({ id: INT_WS }) });
  });

  it('反向从对端看方向互换；忽略自环、缺对端关系；未知节点返回空', () => {
    const wsRows = neighborsOfNode(INT_WS, EDGES, byId);
    expect(wsRows.map((r) => r.key)).toEqual([INT_WS + '->' + EXT_B, INT_DB + '->' + INT_WS]);
    expect(wsRows[0]).toMatchObject({ direction: 'outgoing', relation: 'outbound' });
    expect(wsRows[1]).toMatchObject({ direction: 'incoming', relation: 'lateral' });

    const dirty = [...EDGES, edge(INT_DB, INT_DB), edge('ghost:x', INT_DB)];
    expect(neighborsOfNode(INT_DB, dirty, byId)).toHaveLength(3);
    expect(neighborsOfNode('ghost:y', EDGES, byId)).toEqual([]);
  });

  it('节点超过 6 条关联也全部返回（不被图面的悬停摘要上限截断）', () => {
    const hub = node('asset:hub', 'asset', { label: '枢纽资产', ip: '10.0.0.1', is_internal: true, alert_count: 50 });
    const leaves = Array.from({ length: 10 }, (_, i) => node('ip:203.0.113.' + (i + 1), 'ip', { ip: '203.0.113.' + (i + 1), is_internal: false }));
    const map = indexOf([hub, ...leaves]);
    const edges = leaves.map((leaf, i) => edge(leaf.id, hub.id, { bytes: 1000 * (i + 1), flows: i + 1, alert_count: i % 3 }));
    const rows = neighborsOfNode(hub.id, edges, map);
    expect(rows).toHaveLength(10);
    expect(new Set(rows.map((r) => r.peer.id)).size).toBe(10);
    expect(rows.every((r) => r.direction === 'incoming')).toBe(true);
  });
});

describe('topologyInsights 搜索与网段过滤', () => {
  it('空查询返回全量；纯 IPv4 网段/前缀保持严格过滤（两端都在范围内才保留关系）', () => {
    const all = searchTopology(NODES, EDGES, '  ');
    expect(all.mode).toBe('all');
    expect(all.nodes).toHaveLength(5);
    expect(all.edges).toHaveLength(4);
    expect(all.matchedIds.size).toBe(5);
    expect(all.contextIds.size).toBe(0);

    const extOnly = searchTopology(NODES, EDGES, '198.51');
    expect(extOnly.mode).toBe('scope');
    expect(ids(extOnly.nodes)).toEqual([EXT_B]);
    expect(extOnly.edges).toEqual([]);
    expect([...extOnly.contextIds]).toEqual([]);

    const internal = searchTopology(NODES, EDGES, '10.10.');
    expect(internal.mode).toBe('scope');
    expect(ids(internal.nodes)).toEqual([INT_DB, INT_WS, PROBE].sort());
    expect(internal.edges.map((e) => e.source + '->' + e.target).sort()).toEqual([INT_DB + '->' + INT_WS, PROBE + '->' + INT_DB].sort());
    expect(internal.contextIds.size).toBe(0);
  });

  it('资产名 / 主机名 / 探针 / 完整 IP 搜索：命中节点 + 1 跳直接邻居 + 任一端命中的关系', () => {
    const byLabel = searchTopology(NODES, EDGES, '核心数据库');
    expect(byLabel.mode).toBe('focus');
    expect([...byLabel.matchedIds]).toEqual([INT_DB]);
    expect(ids(byLabel.nodes)).toEqual([EXT_A, INT_DB, INT_WS, PROBE].sort());
    expect([...byLabel.contextIds].sort()).toEqual([EXT_A, INT_WS, PROBE].sort());
    expect(byLabel.edges).toHaveLength(3);
    expect(byLabel.edges.some((e) => e.source === INT_WS && e.target === EXT_B)).toBe(false);

    // 完整 IP 与主机名不按“网段前缀”处理，同样带出直接邻居
    const fullIp = searchTopology(NODES, EDGES, '10.10.1.5');
    expect(fullIp.mode).toBe('focus');
    expect(ids(fullIp.nodes)).toEqual(ids(byLabel.nodes));
    expect(fullIp.edges).toHaveLength(3);
    const host = searchTopology(NODES, EDGES, 'db-01');
    expect(host.mode).toBe('focus');
    expect([...host.matchedIds]).toEqual([INT_DB]);

    const probe = searchTopology(NODES, EDGES, '核心探针');
    expect(probe.mode).toBe('focus');
    expect(ids(probe.nodes)).toEqual([INT_DB, PROBE].sort());
    expect(probe.edges.map((e) => e.source + '->' + e.target)).toEqual([PROBE + '->' + INT_DB]);
    expect(probe.contextIds.has(INT_DB)).toBe(true);
  });

  it('支持多词 AND、中文分区词与英文类型；无结果返回空集合', () => {
    const multi = searchTopology(NODES, EDGES, '核心 数据库');
    expect([...multi.matchedIds]).toEqual([INT_DB]);
    const device = searchTopology(NODES, EDGES, 'database 10.10.1.5');
    expect([...device.matchedIds]).toEqual([INT_DB]);

    const external = searchTopology(NODES, EDGES, '外网');
    expect([...external.matchedIds].sort()).toEqual([EXT_A, EXT_B].sort());
    expect(ids(external.nodes)).toEqual([EXT_A, EXT_B, INT_DB, INT_WS].sort());
    // 只展开一跳：探针是命中节点邻居（内部资产）的邻居，不应被带出
    expect(external.nodes.some((n) => n.id === PROBE)).toBe(false);
    expect(external.edges).toHaveLength(2);

    const probes = searchTopology(NODES, EDGES, 'PROBE');
    expect([...probes.matchedIds]).toEqual([PROBE]);
    const host = searchTopology(NODES, EDGES, 'scanner');
    expect([...host.matchedIds]).toEqual([EXT_A]);
    expect(host.edges.map((e) => e.source + '->' + e.target)).toEqual([EXT_A + '->' + INT_DB]);

    const none = searchTopology(NODES, EDGES, 'no-such-host');
    expect(none.mode).toBe('scope');
    expect(none.nodes).toEqual([]);
    expect(none.edges).toEqual([]);
    expect(none.matchedIds.size).toBe(0);
    expect(none.contextIds.size).toBe(0);

    // 搜索文本包含 IP、资产名、主机名、分区词
    const hay = searchHaystack(byId.get(INT_DB) as TopologyNode);
    expect(hay).toContain('核心数据库');
    expect(hay).toContain('db-01');
    expect(hay).toContain('10.10.1.5');
    expect(hay).toContain('内网');
  });
});

describe('topologyInsights 展示规则与关系类型', () => {
  it('节点分区短标：外网 / 内网 / 探针', () => {
    expect(nodeZoneTag(byId.get(EXT_A) as TopologyNode)).toBe('外网');
    expect(nodeZoneTag(byId.get(EXT_B) as TopologyNode)).toBe('外网');
    expect(nodeZoneTag(byId.get(INT_DB) as TopologyNode)).toBe('内网');
    expect(nodeZoneTag(node('ip:10.10.9.9', 'ip', { is_internal: true }))).toBe('内网');
    expect(nodeZoneTag(node('ip:1.1.1.1', 'ip'))).toBe('外网');
    expect(nodeZoneTag(byId.get(PROBE) as TopologyNode)).toBe('探针');
  });

  it('节点卡片第二行：IP · 主机名（去重）或设备类型，不重复标题', () => {
    expect(nodeCardDetail(byId.get(EXT_A) as TopologyNode)).toBe('scanner.example');
    expect(nodeCardDetail(byId.get(INT_DB) as TopologyNode)).toBe('10.10.1.5 · db-01');
    expect(nodeCardDetail(byId.get(INT_WS) as TopologyNode)).toBe('10.10.2.20');
    expect(nodeCardDetail(byId.get(PROBE) as TopologyNode)).toBe('10.10.0.9');
    expect(nodeCardDetail(node('x', 'ip', { label: 'x', ip: 'x', device_type: 'router' }))).toBe('router');
    expect(nodeCardDetail(node('x', 'ip', { label: 'x', ip: 'x' }))).toBe('');
  });

  it('关系类型由两端分区推导：外→内、内→外、内→内、外→外、探针观测；缺端点返回 null', () => {
    const nodes = indexOf([...NODES, node('probe:p2', 'probe', { label: '旁路探针' })]);
    expect(relationOfEdge(E_RISK, nodes)).toBe('inbound');
    expect(relationOfEdge(E_DNS, nodes)).toBe('outbound');
    expect(relationOfEdge(E_BACK, nodes)).toBe('lateral');
    expect(relationOfEdge(edge(EXT_A, EXT_B), nodes)).toBe('external');
    expect(relationOfEdge(E_PROBE, nodes)).toBe('probe');
    expect(relationOfEdge(edge(PROBE, 'probe:p2'), nodes)).toBe('probe');
    expect(relationOfEdge(edge('ghost:1', INT_DB), nodes)).toBeNull();
    expect(relationOfEdge(E_RISK, new Map())).toBeNull();
  });
});
