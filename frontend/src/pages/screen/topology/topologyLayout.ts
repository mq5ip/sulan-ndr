import type { Severity } from '@/types/api';
import type { TopologyEdge, TopologyNode } from '@/types/screen';
import { SEVERITY_HEX, normalizeSeverity } from '@/components/domain/SeverityBadge';

/**
 * 访问关系图的“分层分区”布局（纯函数，无 DOM 依赖）。
 *
 * 三层泳道自左向右：外部端点 → 内部资产 → 采集探针。
 * 连线严格按 edge.source → edge.target 的真实流向绘制：
 *   - 跨栏：源节点在本栏靠右（或靠左）的锚点出，目的节点在朝向源的一侧锚点入，
 *     箭头永远落在目的节点一侧；
 *   - 同栏：源与目的都从节点右侧边缘出入，用向右鼓出的贝塞尔弧线避免穿过卡片。
 * 节点位置、锚点分配、路径与标签中点都在这里算好，组件只负责渲染与交互。
 */

export type TopologyLaneKey = 'external' | 'internal' | 'probe';

export type TopologySelection =
  | { type: 'node'; id: string }
  | { type: 'edge'; key: string }
  | null;

export const LANE_ORDER: readonly TopologyLaneKey[] = ['external', 'internal', 'probe'];

export interface TopologyLaneMeta {
  title: string;
  subtitle: string;
  /** 英文分区标识，用于画面中的分区编号与副标题 */
  zoneCode: string;
  emptyText: string;
  accent: string;
}

export const LANE_META: Record<TopologyLaneKey, TopologyLaneMeta> = {
  external: {
    title: '外部端点',
    subtitle: '互联网 / 其他网段',
    zoneCode: 'EXTERNAL',
    emptyText: '当前范围无外部端点',
    accent: 'var(--tj-sev-info)',
  },
  internal: {
    title: '内部资产',
    subtitle: '内网主机与服务',
    zoneCode: 'INTERNAL',
    emptyText: '当前范围无内部资产',
    accent: 'var(--tj-cyan-500)',
  },
  probe: {
    title: '采集探针',
    subtitle: '全流量观测节点',
    zoneCode: 'PROBE',
    emptyText: '当前范围无采集探针',
    accent: 'var(--tj-gold-500)',
  },
};

// ---- 访问关系分类（外→内 / 内→外 / 内→内 / 外→外 / 探针观测）----
export type TopologyRelationKey = 'inbound' | 'outbound' | 'lateral' | 'external' | 'probe';
export type TopologyRelationFilter = 'all' | TopologyRelationKey;

export const RELATION_ORDER: readonly TopologyRelationKey[] = [
  'inbound',
  'outbound',
  'lateral',
  'external',
  'probe',
];

export interface RelationMeta {
  label: string;
  description: string;
  accent: string;
}

export const RELATION_META: Record<TopologyRelationKey, RelationMeta> = {
  inbound: {
    label: '外→内',
    description: '外部端点访问内部资产（入站访问）',
    accent: 'var(--tj-cyan-500)',
  },
  outbound: {
    label: '内→外',
    description: '内部资产访问外部端点（出站访问）',
    accent: 'var(--tj-sev-medium)',
  },
  lateral: {
    label: '内→内',
    description: '内部资产之间的东西向访问',
    accent: 'var(--tj-sev-info)',
  },
  external: {
    label: '外→外',
    description: '外部端点之间的访问',
    accent: 'var(--tj-text-3)',
  },
  probe: {
    label: '探针观测',
    description: '采集探针与资产 / 外部端点之间的观测流量',
    accent: 'var(--tj-gold-500)',
  },
};

export const LANE_SHORT_NAME: Record<TopologyLaneKey, string> = {
  external: '外',
  internal: '内',
  probe: '探针',
};

/** 将一条访问关系的源/目的分区映射到关系类别（方向保留：外→内与内→外不同） */
export function relationKeyOfLanes(
  sourceLane: TopologyLaneKey,
  targetLane: TopologyLaneKey,
): TopologyRelationKey {
  if (sourceLane === 'probe' || targetLane === 'probe') return 'probe';
  if (sourceLane === 'external' && targetLane === 'internal') return 'inbound';
  if (sourceLane === 'internal' && targetLane === 'external') return 'outbound';
  if (sourceLane === 'internal' && targetLane === 'internal') return 'lateral';
  return 'external';
}

// ---- 画布与泳道几何（抽象布局单位，经由 CSS transform 等比缩放适配容器） ----
export const GRAPH_PADDING_X = 18;
export const GRAPH_PADDING_Y = 16;
export const LANE_WIDTH = 292;
export const LANE_GAP = 96;
export const CARD_WIDTH = 244;
// 2026-12 可读性重设计：卡片加高到 60、行距 14，给“分区标签 + IP / 资产名”两行信息留出呼吸空间。
export const CARD_HEIGHT = 60;
export const ROW_GAP = 14;
export const LANE_HEADER_HEIGHT = 88;
export const LANE_BOTTOM_PAD = 14;
export const LANE_FOOTER_SPACE = 30;
export const GRAPH_WIDTH = GRAPH_PADDING_X * 2 + LANE_WIDTH * 3 + LANE_GAP * 2;
export const GRAPH_MIN_HEIGHT = 340;

/** 默认每栏最多展示的节点数（超出部分折叠为“展开其余 N 个节点”按钮，不丢数据） */
export const DEFAULT_LANE_LIMIT: Record<TopologyLaneKey, number> = {
  external: 6,
  internal: 6,
  probe: 4,
};

export const MIN_EDGE_WIDTH = 0.9;
export const MAX_EDGE_WIDTH = 3.8;
export const RISKY_EDGE_BONUS = 0.6;
const ANCHOR_INSET = 8;

// ---- 节点语义（类型 / 风险 / 标签） ----
export function isAssetNode(n: TopologyNode): boolean {
  return n.kind === 'asset' || (n.kind !== 'probe' && n.is_internal === true);
}

export function laneOfNode(n: TopologyNode): TopologyLaneKey {
  if (n.kind === 'probe') return 'probe';
  if (n.kind === 'asset' || n.is_internal === true) return 'internal';
  return 'external';
}

export function nodeKindLabel(n: TopologyNode): string {
  if (n.kind === 'probe') return '采集探针';
  if (n.kind === 'asset') return '内部资产';
  return n.is_internal ? '内部节点' : '外部节点';
}

/** 节点卡片的主标题（完整文本，由 CSS 负责省略号） */
export function nodeDisplayName(n: TopologyNode): string {
  return n.label || n.hostname || n.ip || n.id;
}

/** 节点卡片第二行：优先 IP / 主机名，避免与主标题重复 */
export function nodeSecondaryText(n: TopologyNode): string {
  const primary = nodeDisplayName(n);
  if (n.ip && n.ip !== primary) return n.ip;
  if (n.hostname && n.hostname !== primary) return n.hostname;
  if (n.device_type) return n.device_type;
  return nodeKindLabel(n);
}

/** 资产节点 id 形如 asset:<id>，解析失败返回 null */
export function assetIdFromNode(n: TopologyNode): string | null {
  if (n.kind !== 'asset') return null;
  const m = /^asset:(.+)$/.exec(n.id);
  return m ? m[1] : null;
}

export function edgeKeyOf(e: { source: string; target: string }): string {
  return `${e.source}->${e.target}`;
}

/**
 * 节点风险等级：risk_level 可识别时以它为准；否则按告警数分档（与原图着色口径一致）。
 * 返回 null 表示该节点未涉警。
 */
export function nodeSeverity(n: TopologyNode): Severity | null {
  if (typeof n.risk_level === 'string' && n.risk_level) {
    const sev = normalizeSeverity(n.risk_level);
    if (sev !== 'info' || n.risk_level === 'info') return sev;
  }
  if (n.alert_count > 0) {
    if (n.alert_count >= 10) return 'critical';
    if (n.alert_count >= 3) return 'high';
    return 'medium';
  }
  return null;
}

/** 节点强调色：涉警节点按严重级，其余按所在栏类型色 */
export function nodeAccent(n: TopologyNode): string {
  const sev = nodeSeverity(n);
  if (sev) return SEVERITY_HEX[sev];
  return LANE_META[laneOfNode(n)].accent;
}

/** 连线粗细：字节数对数映射；涉警关系额外加粗，便于从背景关系中一眼分辨 */
export function edgeWidthFor(edge: Pick<TopologyEdge, 'bytes' | 'alert_count'>): number {
  const bytes = Number.isFinite(edge.bytes) && edge.bytes > 0 ? edge.bytes : 0;
  const base = Math.max(MIN_EDGE_WIDTH, Math.min(MAX_EDGE_WIDTH, 0.9 + Math.log10(bytes + 1) * 0.5));
  return edge.alert_count > 0 ? Math.min(MAX_EDGE_WIDTH + RISKY_EDGE_BONUS, base + RISKY_EDGE_BONUS) : base;
}

/** 选中连线标签的估算宽度（CJK 全宽，其它字符按 0.62em） */
export function estimateLabelWidth(text: string, fontSize = 10): number {
  let width = 0;
  for (const ch of text) {
    width += /[\u2e80-\u9fff\uff00-\uffef]/.test(ch) ? fontSize : fontSize * 0.62;
  }
  return Math.ceil(width);
}

// ---- 布局结果类型 ----
export interface LayoutNode {
  node: TopologyNode;
  lane: TopologyLaneKey;
  laneIndex: number;
  /** 在本栏可见节点中的序号 */
  index: number;
  x: number;
  y: number;
  width: number;
  height: number;
  cx: number;
  cy: number;
  severity: Severity | null;
  accent: string;
  traffic: number;
  degree: number;
}

export interface LayoutEdge {
  key: string;
  edge: TopologyEdge;
  source: string;
  target: string;
  sourceLane: TopologyLaneKey;
  targetLane: TopologyLaneKey;
  sameLane: boolean;
  /** 正交近似之外的平滑三次贝塞尔路径，起点=源节点锚点，终点=目的节点锚点 */
  d: string;
  /** 起点 / 终点（已含锚点），便于绘制端点光点与方向提示 */
  sourceX: number;
  sourceY: number;
  targetX: number;
  targetY: number;
  midX: number;
  midY: number;
  strokeWidth: number;
  risky: boolean;
  relation: TopologyRelationKey;
}

export interface LayoutLane {
  key: TopologyLaneKey;
  title: string;
  subtitle: string;
  zoneCode: string;
  emptyText: string;
  accent: string;
  x: number;
  y: number;
  width: number;
  height: number;
  nodes: LayoutNode[];
  totalCount: number;
  hiddenCount: number;
  /** 本栏（含折叠）告警节点数 */
  alertNodeCount: number;
  /** 与本栏节点相连的访问关系统计（用于分区头部态势数字） */
  relationCount: number;
  alertEdgeCount: number;
  totalBytes: number;
  totalFlows: number;
}

export interface LayoutChannelFlow {
  relation: TopologyRelationKey;
  from: TopologyLaneKey;
  to: TopologyLaneKey;
  count: number;
  bytes: number;
  alerts: number;
}

/** 相邻分区之间的访问通道（画面上的方向刻度与流量汇总） */
export interface LayoutChannel {
  key: string;
  fromLane: TopologyLaneKey;
  toLane: TopologyLaneKey;
  x: number;
  width: number;
  flows: LayoutChannelFlow[];
}

export interface TopologyLayout {
  width: number;
  /** 当前实际内容高度（展开后可能变高） */
  height: number;
  /** 用于“适配视口”的基准高度（默认折叠态）；展开后不把整图缩到看不清 */
  fitHeight: number;
  lanes: LayoutLane[];
  nodes: LayoutNode[];
  nodeById: Map<string, LayoutNode>;
  edges: LayoutEdge[];
  channels: LayoutChannel[];
  totalNodeCount: number;
  hiddenNodeCount: number;
}

export interface TopologyLayoutOptions {
  /** 已展开的栏：展示该栏全部节点 */
  expanded?: Iterable<TopologyLaneKey>;
  /** 覆盖默认每栏上限（测试或特殊场景使用） */
  limits?: Partial<Record<TopologyLaneKey, number>>;
}

function blockHeight(rows: number): number {
  return rows <= 0 ? 0 : rows * CARD_HEIGHT + (rows - 1) * ROW_GAP;
}

function round2(v: number): number {
  return Math.round(v * 100) / 100;
}

/** 同栏排序：告警多 → 风险分高 → 重要度高 → 流量大 → 同前缀稳定顺序 */
export function compareLaneNodes(
  a: TopologyNode,
  b: TopologyNode,
  trafficOf: (id: string) => number,
): number {
  return (
    (b.alert_count ?? 0) - (a.alert_count ?? 0) ||
    (b.risk_score ?? 0) - (a.risk_score ?? 0) ||
    (b.importance ?? 0) - (a.importance ?? 0) ||
    trafficOf(b.id) - trafficOf(a.id) ||
    a.id.localeCompare(b.id)
  );
}

interface AnchorEnd {
  edgeIndex: number;
  role: 'source' | 'target';
  otherY: number;
  otherX: number;
  otherId: string;
}

interface RawEdge {
  edge: TopologyEdge;
  key: string;
  sourceNode: LayoutNode;
  targetNode: LayoutNode;
  sourceSide: 'L' | 'R';
  targetSide: 'L' | 'R';
  sameLane: boolean;
}

export function computeTopologyLayout(
  nodes: readonly TopologyNode[],
  edges: readonly TopologyEdge[],
  options: TopologyLayoutOptions = {},
): TopologyLayout {
  const expanded = new Set<TopologyLaneKey>(options.expanded ?? []);
  const limits: Record<TopologyLaneKey, number> = { ...DEFAULT_LANE_LIMIT, ...(options.limits ?? {}) };

  // 节点去重（同 id 只保留首个）
  const uniqueNodes: TopologyNode[] = [];
  const seenNodes = new Set<string>();
  for (const n of nodes) {
    if (!n || !n.id || seenNodes.has(n.id)) continue;
    seenNodes.add(n.id);
    uniqueNodes.push(n);
  }

  // 连线去重：同一 source->target 只保留字节数最大的一条；自环不绘制
  const edgeMap = new Map<string, TopologyEdge>();
  for (const e of edges) {
    if (!e || e.source === e.target) continue;
    const k = edgeKeyOf(e);
    const prev = edgeMap.get(k);
    if (!prev || (e.bytes ?? 0) > (prev.bytes ?? 0)) edgeMap.set(k, e);
  }
  const uniqueEdges = [...edgeMap.values()];

  const traffic = new Map<string, number>();
  const degree = new Map<string, number>();
  for (const e of uniqueEdges) {
    const bytes = Number.isFinite(e.bytes) ? e.bytes : 0;
    traffic.set(e.source, (traffic.get(e.source) ?? 0) + bytes);
    traffic.set(e.target, (traffic.get(e.target) ?? 0) + bytes);
    degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
    degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
  }
  const trafficOf = (id: string) => traffic.get(id) ?? 0;

  const nodeLookup = new Map(uniqueNodes.map((n) => [n.id, n] as const));
  const laneStats: Record<
    TopologyLaneKey,
    { relationCount: number; alertEdgeCount: number; totalBytes: number; totalFlows: number }
  > = {
    external: { relationCount: 0, alertEdgeCount: 0, totalBytes: 0, totalFlows: 0 },
    internal: { relationCount: 0, alertEdgeCount: 0, totalBytes: 0, totalFlows: 0 },
    probe: { relationCount: 0, alertEdgeCount: 0, totalBytes: 0, totalFlows: 0 },
  };
  const channelFlows = new Map<string, Map<string, LayoutChannelFlow>>();
  const addChannelFlow = (gapKey: string, from: TopologyLaneKey, to: TopologyLaneKey, e: TopologyEdge) => {
    let byDirection = channelFlows.get(gapKey);
    if (!byDirection) {
      byDirection = new Map();
      channelFlows.set(gapKey, byDirection);
    }
    const dirKey = `${from}->${to}`;
    const prev = byDirection.get(dirKey);
    const bytes = Number.isFinite(e.bytes) && e.bytes > 0 ? e.bytes : 0;
    const alerts = e.alert_count > 0 ? e.alert_count : 0;
    if (prev) {
      prev.count += 1;
      prev.bytes += bytes;
      prev.alerts += alerts;
    } else {
      byDirection.set(dirKey, {
        relation: relationKeyOfLanes(from, to),
        from,
        to,
        count: 1,
        bytes,
        alerts,
      });
    }
  };
  for (const e of uniqueEdges) {
    const sn = nodeLookup.get(e.source);
    const tn = nodeLookup.get(e.target);
    if (!sn || !tn) continue;
    const sl = laneOfNode(sn);
    const tl = laneOfNode(tn);
    const bytes = Number.isFinite(e.bytes) && e.bytes > 0 ? e.bytes : 0;
    const flows = Number.isFinite(e.flows) && e.flows > 0 ? e.flows : 0;
    for (const laneKey of new Set<TopologyLaneKey>([sl, tl])) {
      const st = laneStats[laneKey];
      st.relationCount += 1;
      if ((e.alert_count ?? 0) > 0) st.alertEdgeCount += 1;
      st.totalBytes += bytes;
      st.totalFlows += flows;
    }
    if (sl === 'external' && tl === 'internal') addChannelFlow('external-internal', sl, tl, e);
    else if (sl === 'internal' && tl === 'external') addChannelFlow('external-internal', sl, tl, e);
    else if ((sl === 'internal' && tl === 'probe') || (sl === 'probe' && tl === 'internal')) {
      addChannelFlow('internal-probe', sl, tl, e);
    }
  }

  const grouped: Record<TopologyLaneKey, TopologyNode[]> = { external: [], internal: [], probe: [] };
  for (const n of uniqueNodes) grouped[laneOfNode(n)].push(n);
  for (const key of LANE_ORDER) {
    grouped[key].sort((a, b) => compareLaneNodes(a, b, trafficOf));
  }

  const visibleByLane: Record<TopologyLaneKey, TopologyNode[]> = { external: [], internal: [], probe: [] };
  for (const key of LANE_ORDER) {
    const limit = Math.max(0, limits[key]);
    visibleByLane[key] = expanded.has(key) ? grouped[key] : grouped[key].slice(0, limit);
  }

  // 默认（折叠态）高度：用于 fit 基准，避免用户点开“展开全部”后整张图被缩到看不清
  const defaultRows = Math.max(
    0,
    ...LANE_ORDER.map((key) => Math.min(grouped[key].length, Math.max(0, limits[key]))),
  );
  const defaultHasHidden = LANE_ORDER.some((key) => grouped[key].length > Math.max(0, limits[key]));
  const fitHeight = Math.max(
    GRAPH_MIN_HEIGHT,
    GRAPH_PADDING_Y * 2 +
      LANE_HEADER_HEIGHT +
      blockHeight(defaultRows) +
      LANE_BOTTOM_PAD +
      (defaultHasHidden ? LANE_FOOTER_SPACE : 0),
  );

  const rowsMax = Math.max(1, ...LANE_ORDER.map((key) => visibleByLane[key].length));
  const hasHidden = LANE_ORDER.some((key) => visibleByLane[key].length < grouped[key].length);
  const height = Math.max(
    GRAPH_MIN_HEIGHT,
    GRAPH_PADDING_Y * 2 +
      LANE_HEADER_HEIGHT +
      blockHeight(rowsMax) +
      LANE_BOTTOM_PAD +
      (hasHidden ? LANE_FOOTER_SPACE : 0),
  );
  const laneHeight = height - GRAPH_PADDING_Y * 2;

  const lanes: LayoutLane[] = [];
  const layoutNodes: LayoutNode[] = [];
  const nodeById = new Map<string, LayoutNode>();
  const laneIndexByKey: Record<TopologyLaneKey, number> = { external: 0, internal: 1, probe: 2 };

  LANE_ORDER.forEach((key, laneIndex) => {
    const meta = LANE_META[key];
    const x = GRAPH_PADDING_X + laneIndex * (LANE_WIDTH + LANE_GAP);
    const visible = visibleByLane[key];
    const block = blockHeight(visible.length);
    const available =
      laneHeight - LANE_HEADER_HEIGHT - LANE_BOTTOM_PAD - (hasHidden ? LANE_FOOTER_SPACE : 0);
    const startY = GRAPH_PADDING_Y + LANE_HEADER_HEIGHT + Math.max(0, (available - block) / 2);
    const cardX = x + (LANE_WIDTH - CARD_WIDTH) / 2;

    const laneNodes: LayoutNode[] = visible.map((node, index) => {
      const ln: LayoutNode = {
        node,
        lane: key,
        laneIndex,
        index,
        x: cardX,
        y: startY + index * (CARD_HEIGHT + ROW_GAP),
        width: CARD_WIDTH,
        height: CARD_HEIGHT,
        cx: cardX + CARD_WIDTH / 2,
        cy: startY + index * (CARD_HEIGHT + ROW_GAP) + CARD_HEIGHT / 2,
        severity: nodeSeverity(node),
        accent: nodeAccent(node),
        traffic: trafficOf(node.id),
        degree: degree.get(node.id) ?? 0,
      };
      layoutNodes.push(ln);
      nodeById.set(node.id, ln);
      return ln;
    });

    lanes.push({
      key,
      title: meta.title,
      subtitle: meta.subtitle,
      zoneCode: meta.zoneCode,
      emptyText: meta.emptyText,
      accent: meta.accent,
      x,
      y: GRAPH_PADDING_Y,
      width: LANE_WIDTH,
      height: laneHeight,
      nodes: laneNodes,
      totalCount: grouped[key].length,
      hiddenCount: grouped[key].length - visible.length,
      alertNodeCount: grouped[key].filter((n) => n.alert_count > 0).length,
      relationCount: laneStats[key].relationCount,
      alertEdgeCount: laneStats[key].alertEdgeCount,
      totalBytes: laneStats[key].totalBytes,
      totalFlows: laneStats[key].totalFlows,
    });
  });

  const channelDefs: Array<Pick<LayoutChannel, 'key' | 'fromLane' | 'toLane'>> = [
    { key: 'external-internal', fromLane: 'external', toLane: 'internal' },
    { key: 'internal-probe', fromLane: 'internal', toLane: 'probe' },
  ];
  const channels: LayoutChannel[] = channelDefs.map((def) => {
    const fromLane = lanes.find((l) => l.key === def.fromLane);
    const x = (fromLane?.x ?? 0) + LANE_WIDTH;
    const byDirection = channelFlows.get(def.key);
    const flows = byDirection
      ? [...byDirection.values()].sort(
          (a, b) =>
            (a.from === def.fromLane ? -1 : 1) - (b.from === def.fromLane ? -1 : 1) ||
            b.count - a.count ||
            b.bytes - a.bytes,
        )
      : [];
    return { ...def, x, width: LANE_GAP, flows };
  });

  // ---- 连线锚点分配 ----
  const buckets = new Map<string, { L: AnchorEnd[]; R: AnchorEnd[] }>();
  const bucketFor = (id: string) => {
    let b = buckets.get(id);
    if (!b) {
      b = { L: [], R: [] };
      buckets.set(id, b);
    }
    return b;
  };

  const rawEdges: RawEdge[] = [];
  for (const e of uniqueEdges) {
    const s = nodeById.get(e.source);
    const t = nodeById.get(e.target);
    if (!s || !t) continue;
    let sourceSide: 'L' | 'R';
    let targetSide: 'L' | 'R';
    if (s.laneIndex === t.laneIndex) {
      // 同栏：统一从右侧出入，避免弧线压住卡片文字
      sourceSide = 'R';
      targetSide = 'R';
    } else if (s.laneIndex < t.laneIndex) {
      sourceSide = 'R';
      targetSide = 'L';
    } else {
      sourceSide = 'L';
      targetSide = 'R';
    }
    const edgeIndex = rawEdges.length;
    rawEdges.push({
      edge: e,
      key: edgeKeyOf(e),
      sourceNode: s,
      targetNode: t,
      sourceSide,
      targetSide,
      sameLane: s.laneIndex === t.laneIndex,
    });
    bucketFor(s.node.id)[sourceSide].push({
      edgeIndex,
      role: 'source',
      otherY: t.cy,
      otherX: t.cx,
      otherId: t.node.id,
    });
    bucketFor(t.node.id)[targetSide].push({
      edgeIndex,
      role: 'target',
      otherY: s.cy,
      otherX: s.cx,
      otherId: s.node.id,
    });
  }

  const sourceAnchors: Array<{ x: number; y: number }> = new Array(rawEdges.length);
  const targetAnchors: Array<{ x: number; y: number }> = new Array(rawEdges.length);
  for (const [nodeId, sides] of buckets) {
    const ln = nodeById.get(nodeId);
    if (!ln) continue;
    for (const side of ['L', 'R'] as const) {
      const ends = sides[side];
      if (ends.length === 0) continue;
      ends.sort(
        (a, b) =>
          a.otherY - b.otherY ||
          a.otherX - b.otherX ||
          a.otherId.localeCompare(b.otherId) ||
          a.edgeIndex - b.edgeIndex ||
          (a.role === b.role ? 0 : a.role === 'source' ? -1 : 1),
      );
      const usable = ln.height - ANCHOR_INSET * 2;
      const x = side === 'R' ? ln.x + ln.width : ln.x;
      ends.forEach((end, i) => {
        const y = ln.y + ANCHOR_INSET + (usable * (i + 1)) / (ends.length + 1);
        const anchor = { x, y };
        if (end.role === 'source') sourceAnchors[end.edgeIndex] = anchor;
        else targetAnchors[end.edgeIndex] = anchor;
      });
    }
  }

  const layoutEdges: LayoutEdge[] = [];
  rawEdges.forEach((re, i) => {
    const s = sourceAnchors[i];
    const t = targetAnchors[i];
    if (!s || !t) return;
    const strokeWidth = edgeWidthFor(re.edge);
    let d: string;
    let midX: number;
    let midY: number;
    if (re.sameLane) {
      const bulge = 24 + Math.min(14, strokeWidth * 3);
      const c1x = s.x + bulge;
      const c2x = t.x + bulge;
      d = `M ${round2(s.x)} ${round2(s.y)} C ${round2(c1x)} ${round2(s.y)}, ${round2(c2x)} ${round2(t.y)}, ${round2(t.x)} ${round2(t.y)}`;
      midX = (s.x + 3 * c1x + 3 * c2x + t.x) / 8;
      midY = (s.y + t.y) / 2;
    } else {
      const dx = t.x - s.x;
      const direction = dx >= 0 ? 1 : -1;
      const offset = Math.max(24, Math.abs(dx) * 0.45);
      const c1x = s.x + direction * offset;
      const c2x = t.x - direction * offset;
      d = `M ${round2(s.x)} ${round2(s.y)} C ${round2(c1x)} ${round2(s.y)}, ${round2(c2x)} ${round2(t.y)}, ${round2(t.x)} ${round2(t.y)}`;
      midX = (s.x + 3 * c1x + 3 * c2x + t.x) / 8;
      midY = (s.y + t.y) / 2;
    }
    layoutEdges.push({
      key: re.key,
      edge: re.edge,
      source: re.edge.source,
      target: re.edge.target,
      sourceLane: re.sourceNode.lane,
      targetLane: re.targetNode.lane,
      sameLane: re.sameLane,
      d,
      sourceX: s.x,
      sourceY: s.y,
      targetX: t.x,
      targetY: t.y,
      midX,
      midY,
      strokeWidth,
      risky: re.edge.alert_count > 0,
      relation: relationKeyOfLanes(re.sourceNode.lane, re.targetNode.lane),
    });
  });

  return {
    width: GRAPH_WIDTH,
    height,
    fitHeight,
    lanes,
    nodes: layoutNodes,
    nodeById,
    edges: layoutEdges,
    channels,
    totalNodeCount: uniqueNodes.length,
    hiddenNodeCount: uniqueNodes.length - layoutNodes.length,
  };
}
