import type { TopologyEdge, TopologyNode } from '@/types/screen';
import {
  LANE_META,
  RELATION_META,
  edgeKeyOf,
  laneOfNode,
  nodeDisplayName,
  nodeKindLabel,
  relationKeyOfLanes,
  type TopologyRelationKey,
} from './topologyLayout';

/**
 * 访问关系图的纯函数“洞察层”：探针归属、节点关联关系、混合搜索与节点卡片文案。
 * 组件与测试共用这里的规则，避免在 JSX 中散落推断。
 *
 * 探针归属的证据边界：
 * 后端 /dashboards/topology 只返回 flow 聚合（源/目的 IP、协议、流量、告警）与节点，
 * 不返回每条流实际由哪个采集探针上报。因此前端**只能**把“端点本身就是采集探针”的
 * 关系直接归属到该探针；其余关系一律标为“未提供探针归属”，绝不按“只有一条探针”
 * 或网段猜测归属。
 */

export const UNATTRIBUTED_PROBE_LABEL = '未提供探针归属';

export type EdgeProbeStatus = 'probe-endpoint' | 'unattributed';

export interface EdgeProbeAttribution {
  status: EdgeProbeStatus;
  /** 可直接确认的探针节点 ID（仅端点 kind=probe） */
  probeIds: string[];
  probeNames: string[];
  /** 归属简称：探针名（双探针为 “A → B”）或 “未提供探针归属” */
  label: string;
  /** 带端别说明的详情文案 */
  detail: string;
  attributed: boolean;
}

export function edgeProbeAttribution(
  edge: TopologyEdge,
  nodeById: ReadonlyMap<string, TopologyNode>,
): EdgeProbeAttribution {
  const source = nodeById.get(edge.source);
  const target = nodeById.get(edge.target);
  const sourceProbe = source?.kind === 'probe' ? source : null;
  // 缺任一端点时不完整，不做归属；自环探针只记一次（来源探针）
  const targetProbe = target?.kind === 'probe' && target.id !== source?.id ? target : null;
  if (!source || !target || (!sourceProbe && !targetProbe)) {
    return {
      status: 'unattributed',
      probeIds: [],
      probeNames: [],
      label: UNATTRIBUTED_PROBE_LABEL,
      detail: UNATTRIBUTED_PROBE_LABEL,
      attributed: false,
    };
  }
  const ends: { probe: TopologyNode; role: string }[] = [];
  if (sourceProbe) ends.push({ probe: sourceProbe, role: '来源探针' });
  if (targetProbe) ends.push({ probe: targetProbe, role: '目的探针' });
  const probeNames = ends.map((e) => nodeDisplayName(e.probe));
  const label = probeNames.join(' → ');
  const detail =
    ends.length === 1 ? `${ends[0].role} · ${probeNames[0]}` : `来源探针 ${probeNames[0]} → 目的探针 ${probeNames[1]}`;
  return {
    status: 'probe-endpoint',
    probeIds: ends.map((e) => e.probe.id),
    probeNames,
    label,
    detail,
    attributed: true,
  };
}

export interface TopologyNeighbor {
  edge: TopologyEdge;
  key: string;
  peer: TopologyNode;
  /** outgoing：选中节点是源（它访问 peer）；incoming：选中节点是目的（peer 访问它） */
  direction: 'outgoing' | 'incoming';
  relation: TopologyRelationKey;
  relationLabel: string;
  probe: EdgeProbeAttribution;
}

/** 选中节点的全部直接关联关系（不含自环与缺端点的边），按告警→流量→key 排序。 */
export function neighborsOfNode(
  nodeId: string,
  edges: readonly TopologyEdge[],
  nodeById: ReadonlyMap<string, TopologyNode>,
): TopologyNeighbor[] {
  const self = nodeById.get(nodeId);
  if (!self) return [];
  const result: TopologyNeighbor[] = [];
  for (const edge of edges) {
    if (edge.source === edge.target) continue;
    const outgoing = edge.source === nodeId;
    const incoming = edge.target === nodeId;
    if (!outgoing && !incoming) continue;
    const peer = nodeById.get(outgoing ? edge.target : edge.source);
    if (!peer) continue;
    // 关系类型按真实访问方向（源分区 → 目的分区）推导，入方向不能把自身当源
    const relation = outgoing
      ? relationKeyOfLanes(laneOfNode(self), laneOfNode(peer))
      : relationKeyOfLanes(laneOfNode(peer), laneOfNode(self));
    result.push({
      edge,
      key: edgeKeyOf(edge),
      peer,
      direction: outgoing ? 'outgoing' : 'incoming',
      relation,
      relationLabel: RELATION_META[relation].label,
      probe: edgeProbeAttribution(edge, nodeById),
    });
  }
  return result.sort(
    (a, b) =>
      b.edge.alert_count - a.edge.alert_count ||
      b.edge.bytes - a.edge.bytes ||
      a.key.localeCompare(b.key),
  );
}

export interface TopologySearchResult {
  nodes: TopologyNode[];
  edges: TopologyEdge[];
  /** 命中查询词的节点 ID */
  matchedIds: Set<string>;
  /** 为补全关联而带出的直接邻居节点 ID（不含命中节点本身） */
  contextIds: Set<string>;
  /**
   * all：无查询；
   * scope：IPv4 网段/前缀过滤（只保留命中节点，且边两端都命中），保持既有网段过滤语义；
   * focus：按 IP / 资产名 / 主机名 / 探针名搜索，命中节点 + 直接邻居 + 相关边。
   */
  mode: 'all' | 'scope' | 'focus';
}

const ZONE_KEYWORDS: Record<'external' | 'internal' | 'probe', string> = {
  external: '外网 外网资产 外部资产 外部节点 外部端点 互联网 external',
  internal: '内网 内网资产 内部资产 内部节点 内网主机 internal',
  probe: '探针 采集探针 探针节点 probe',
};

function zoneOfNode(n: TopologyNode): 'external' | 'internal' | 'probe' {
  const lane = laneOfNode(n);
  return lane === 'probe' ? 'probe' : lane === 'internal' ? 'internal' : 'external';
}

/** 节点级搜索文本：IP / 资产名 / 主机名 / 设备类型 / ID / 类型名 / 中文分区词 */
export function searchHaystack(node: TopologyNode): string {
  const zone = zoneOfNode(node);
  return [
    node.ip,
    node.label,
    node.hostname,
    node.device_type,
    node.id,
    nodeKindLabel(node),
    LANE_META[laneOfNode(node)].title,
    LANE_META[laneOfNode(node)].zoneCode,
    ZONE_KEYWORDS[zone],
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase();
}

/** 仅当查询是 IPv4 网段/前缀（点分数字，可带结尾点）且不是某个节点的完整 IP 时，沿用严格过滤语义。 */
function isStrictIpScopeQuery(raw: string, matched: readonly TopologyNode[]): boolean {
  if (!/^\d{1,3}(\.\d{1,3})*\.?$/.test(raw)) return false;
  return !matched.some((n) => (n.ip ?? '').trim().toLowerCase() === raw.replace(/\.$/, ''));
}

export function searchTopology(
  nodes: readonly TopologyNode[],
  edges: readonly TopologyEdge[],
  query: string,
): TopologySearchResult {
  const raw = query.trim().toLowerCase();
  const nodeIds = new Set(nodes.map((n) => n.id));
  const usableEdges = edges.filter((e) => nodeIds.has(e.source) && nodeIds.has(e.target));
  if (!raw) {
    return {
      nodes: [...nodes],
      edges: usableEdges,
      matchedIds: new Set(nodeIds),
      contextIds: new Set(),
      mode: 'all',
    };
  }
  const tokens = raw.split(/\s+/).filter(Boolean);
  const matched = nodes.filter((n) => {
    const hay = searchHaystack(n);
    return tokens.every((t) => hay.includes(t));
  });
  const matchedIds = new Set(matched.map((n) => n.id));
  if (matched.length === 0) {
    return { nodes: [], edges: [], matchedIds, contextIds: new Set(), mode: 'scope' };
  }
  if (tokens.length === 1 && isStrictIpScopeQuery(raw, matched)) {
    const scopedEdges = usableEdges.filter((e) => matchedIds.has(e.source) && matchedIds.has(e.target));
    return { nodes: matched, edges: scopedEdges, matchedIds, contextIds: new Set(), mode: 'scope' };
  }
  // focus：命中节点 + 1 跳直接邻居 + 任一端命中的关系
  const keepIds = new Set(matchedIds);
  const focusEdges = usableEdges.filter((e) => matchedIds.has(e.source) || matchedIds.has(e.target));
  for (const e of focusEdges) {
    keepIds.add(e.source);
    keepIds.add(e.target);
  }
  const contextIds = new Set<string>();
  for (const id of keepIds) {
    if (!matchedIds.has(id)) contextIds.add(id);
  }
  return {
    nodes: nodes.filter((n) => keepIds.has(n.id)),
    edges: focusEdges,
    matchedIds,
    contextIds,
    mode: 'focus',
  };
}

export interface ProbeAttributionSummary {
  total: number;
  attributed: number;
  unattributed: number;
  /** 可直接归属的探针名称（去重） */
  probes: string[];
}

/** 当前关系集合的探针归属覆盖情况：可直接归属（探针端点）多少条、未提供归属多少条。 */
export function probeAttributionSummary(
  edges: readonly TopologyEdge[],
  nodeById: ReadonlyMap<string, TopologyNode>,
): ProbeAttributionSummary {
  let attributed = 0;
  let unattributed = 0;
  const probes = new Set<string>();
  for (const edge of edges) {
    const attr = edgeProbeAttribution(edge, nodeById);
    if (attr.attributed) {
      attributed += 1;
      for (const name of attr.probeNames) probes.add(name);
    } else {
      unattributed += 1;
    }
  }
  return { total: edges.length, attributed, unattributed, probes: [...probes].sort((a, b) => a.localeCompare(b)) };
}

/** 关系类型（分区映射）；缺端点时返回 null。 */
export function relationOfEdge(
  edge: TopologyEdge,
  nodeById: ReadonlyMap<string, TopologyNode>,
): TopologyRelationKey | null {
  const s = nodeById.get(edge.source);
  const t = nodeById.get(edge.target);
  if (!s || !t) return null;
  return relationKeyOfLanes(laneOfNode(s), laneOfNode(t));
}

/** 节点卡片的分区短标：外网 / 内网 / 探针 */
export function nodeZoneTag(node: TopologyNode): string {
  const zone = zoneOfNode(node);
  return zone === 'probe' ? '探针' : zone === 'internal' ? '内网' : '外网';
}

/**
 * 节点卡片第二行（不重复标题）：优先 “IP · 主机名”（去掉与标题相同的部分），
 * 否则设备类型；都没有时返回空串（由调用方省略该行）。
 */
export function nodeCardDetail(node: TopologyNode): string {
  const primary = (nodeDisplayName(node) || '').trim();
  const parts: string[] = [];
  const ip = (node.ip ?? '').trim();
  const hostname = (node.hostname ?? '').trim();
  if (ip && ip !== primary) parts.push(ip);
  if (hostname && hostname !== primary && hostname !== ip) parts.push(hostname);
  if (parts.length > 0) return parts.join(' · ');
  const deviceType = (node.device_type ?? '').trim();
  return deviceType && deviceType !== primary ? deviceType : '';
}

/** 便于测试/调试：一条关系两端节点的简称（“源 → 目的”）。 */
export function edgeEndpointLabel(edge: TopologyEdge, nodeById: ReadonlyMap<string, TopologyNode>): string {
  const s = nodeById.get(edge.source);
  const t = nodeById.get(edge.target);
  return `${s?.ip || s?.label || edge.source} → ${t?.ip || t?.label || edge.target}`;
}
