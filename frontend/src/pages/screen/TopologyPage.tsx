import { useCallback, useEffect, useMemo, useState } from 'react';
import { BackendFreshness } from './components/BackendFreshness';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowDownLeft,
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
  Crosshair,
  Maximize2,
  Minimize2,
  Network,
  Pause,
  Play,
  RotateCcw,
  Radar,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import { Button } from '@/components/ui/Button';
import { RiskScore } from '@/components/domain/RiskScore';
import { SeverityBadge, normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { useDebouncedValue } from '@/hooks/useDebouncedValue';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber } from '@/lib/format';
import type { ScreenWindow, TopologyEdge, TopologyNode, TopologyResponse } from '@/types/screen';
import {
  ScreenBadge,
  ScreenEmpty,
  ScreenError,
  ScreenHeader,
  ScreenPanel,
  ScreenSkeleton,
  ScreenWindowSwitch,
} from './components/ScreenUI';
import { usePrefersReducedMotion, useScreenLive, useScreenWindow } from './hooks';
import { screenQueryRefetchInterval } from './realtime';
import { truncateText } from './utils';
import { TopologyGraph } from './topology/TopologyGraph';
import {
  RELATION_META,
  RELATION_ORDER,
  assetIdFromNode,
  edgeKeyOf,
  isAssetNode,
  laneOfNode,
  nodeAccent,
  nodeDisplayName,
  nodeKindLabel,
  relationKeyOfLanes,
  type TopologyRelationFilter,
  type TopologyRelationKey,
  type TopologySelection,
} from './topology/topologyLayout';
import {
  edgeProbeAttribution,
  neighborsOfNode,
  probeAttributionSummary,
  relationOfEdge,
  searchTopology,
} from './topology/topologyInsights';
import './topology/topology.css';

/** 默认“访问关系清单”一次展示的最大条数；超出时提示用关系筛选 / 搜索缩小范围 */
const RELATION_INDEX_LIMIT = 60;

/** 从拓扑进入现有工作台的查询下钻；无 ID 时使用服务端全文检索，不把模糊结果冒充精确关联。 */
function drillSearchTarget(path: '/alerts' | '/events' | '/assets', ip: string): string {
  return path + '?q=' + encodeURIComponent(ip);
}

function useFullscreen(): [boolean, () => void] {
  const [isFullscreen, setIsFullscreen] = useState(false);
  useEffect(() => {
    const onChange = () => setIsFullscreen(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onChange);
    onChange();
    return () => document.removeEventListener('fullscreenchange', onChange);
  }, []);
  const toggle = () => {
    try {
      if (document.fullscreenElement) {
        const p = document.exitFullscreen?.();
        if (p) void p.catch(() => undefined);
      } else {
        const p = document.documentElement.requestFullscreen?.();
        if (p) void p.catch(() => undefined);
      }
    } catch {
      /* 全屏不可用时静默忽略 */
    }
  };
  return [isFullscreen, toggle];
}

export default function TopologyPage() {
  const navigate = useNavigate();
  const [win, setWin] = useScreenWindow('realtime');
  const [includeProbes, setIncludeProbes] = useState(true);
  const [subnetInput, setSubnetInput] = useState('');
  const subnet = useDebouncedValue(subnetInput, 200).trim().toLowerCase();
  const [selected, setSelected] = useState<TopologySelection>(null);
  const [relationFilter, setRelationFilter] = useState<TopologyRelationFilter>('all');
  const [frozen, setFrozen] = useState<TopologyResponse | null>(null);
  const [frozenAt, setFrozenAt] = useState<Date | null>(null);
  const paused = frozen !== null;
  const [isFullscreen, toggleFullscreen] = useFullscreen();
  const reduced = usePrefersReducedMotion();
  // 视角与展开状态由 TopologyGraph 按 scopeKey 复位；realtime 刷新（同 scope）不重置视角。
  const scopeKey = `${win}|${includeProbes ? 1 : 0}|${subnet}`;

  const queryKey = useMemo(() => ['screen', 'topology', win, includeProbes] as const, [win, includeProbes]);
  const topoQ = useQuery({
    queryKey,
    queryFn: ({ signal }) => dashboardsApi.topology({ window: win, limit: 80, include_probes: includeProbes }, signal),
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    placeholderData: (prev) => (prev && prev.window === win && !paused ? prev : undefined),
    refetchInterval: (query) => screenQueryRefetchInterval(win, query, { paused }),
  });

  // 暂停：冻结当前画面（15s 软刷新/WS 失效仍在后台拉取，但画面不更新）
  const data = frozen ?? topoQ.data;

  useScreenLive({ enabled: !paused, window: win });

  // 切换窗口/探针开关时解除冻结，避免展示旧窗口快照
  useEffect(() => {
    setFrozen(null);
    setFrozenAt(null);
    setSelected(null);
  }, [win, includeProbes]);

  const togglePause = useCallback(() => {
    if (frozen) {
      setFrozen(null);
      setFrozenAt(null);
    } else if (topoQ.data) {
      setFrozen(topoQ.data);
      setFrozenAt(new Date());
    }
  }, [frozen, topoQ.data]);

  const allNodes = useMemo(() => data?.nodes ?? [], [data?.nodes]);
  const allEdges = useMemo(() => data?.edges ?? [], [data?.edges]);
  const nodeById = useMemo(() => new Map(allNodes.map((n) => [n.id, n])), [allNodes]);
  const edgeByKey = useMemo(() => {
    const m = new Map<string, TopologyEdge>();
    for (const e of allEdges) {
      const k = edgeKeyOf(e);
      const prev = m.get(k);
      if (!prev || e.bytes > prev.bytes) m.set(k, e);
    }
    return m;
  }, [allEdges]);

  // 搜索 / 网段过滤（规则集中在 topologyInsights.searchTopology）：
  //  - IPv4 网段或前缀：保持“严格过滤”，只留命中节点，且仅保留两端都在结果内的关系；
  //  - IP / 资产名 / 主机名 / 探针名：命中节点 + 1 跳直接邻居 + 任一端命中的关系（默认即可看清谁访问谁）；
  //  - 无输入：全量数据。
  const filtered = useMemo(() => searchTopology(allNodes, allEdges, subnet), [allNodes, allEdges, subnet]);

  // 访问关系筛选：按源/目的所在分区计算关系类别（外→内 / 内→外 / 内→内 / 外→外 / 探针观测）
  const relationCounts = useMemo(() => {
    const counts: Record<TopologyRelationKey, number> = {
      inbound: 0,
      outbound: 0,
      lateral: 0,
      external: 0,
      probe: 0,
    };
    for (const e of filtered.edges) {
      const s = nodeById.get(e.source);
      const t = nodeById.get(e.target);
      if (!s || !t) continue;
      counts[relationKeyOfLanes(laneOfNode(s), laneOfNode(t))] += 1;
    }
    return counts;
  }, [filtered.edges, nodeById]);

  const relationFiltered = useMemo(() => {
    if (relationFilter === 'all') return filtered;
    const keepIds = new Set<string>();
    const edges = filtered.edges.filter((e) => {
      const s = nodeById.get(e.source);
      const t = nodeById.get(e.target);
      if (!s || !t) return false;
      const keep = relationKeyOfLanes(laneOfNode(s), laneOfNode(t)) === relationFilter;
      if (keep) {
        keepIds.add(e.source);
        keepIds.add(e.target);
      }
      return keep;
    });
    return { nodes: filtered.nodes.filter((n) => keepIds.has(n.id)), edges };
  }, [filtered, relationFilter, nodeById]);

  useEffect(() => {
    setSelected(null);
  }, [relationFilter]);

  // ---- 右侧详情与排行：只依赖过滤后的数据 ----
  const topEdges = useMemo(
    () => [...relationFiltered.edges].sort((a, b) => b.bytes - a.bytes).slice(0, 6),
    [relationFiltered.edges],
  );
  const riskNodes = useMemo(
    () =>
      relationFiltered.nodes
        .filter((n) => n.alert_count > 0 || (n.risk_score ?? 0) > 0)
        .sort((a, b) => b.alert_count - a.alert_count || (b.risk_score ?? 0) - (a.risk_score ?? 0))
        .slice(0, 6),
    [relationFiltered.nodes],
  );

  const selectedNode = selected?.type === 'node' ? nodeById.get(selected.id) ?? null : null;
  const selectedEdge = selected?.type === 'edge' ? edgeByKey.get(selected.key) ?? null : null;

  // 过滤 / 搜索 / 关系筛选变化后，只保留仍在当前结果集里的选中项；
  // 实时刷新（同 scope）数据仍在时不清选中，便于持续观察同一节点或关系。
  const selectedNodeId = selectedNode?.id ?? null;
  const selectedEdgeKey = selected?.type === 'edge' ? selected.key : null;
  useEffect(() => {
    if (selectedNodeId !== null) {
      if (!relationFiltered.nodes.some((n) => n.id === selectedNodeId)) setSelected(null);
    } else if (selectedEdgeKey !== null) {
      if (!relationFiltered.edges.some((e) => edgeKeyOf(e) === selectedEdgeKey)) setSelected(null);
    }
  }, [selectedNodeId, selectedEdgeKey, relationFiltered]);

  // 选中节点的全部关联关系（方向、对端 IP / 资产、关系类型、探针归属、流量 / 会话 / 告警）
  const selectedNeighbors = useMemo(
    () => (selectedNodeId ? neighborsOfNode(selectedNodeId, relationFiltered.edges, nodeById) : []),
    [selectedNodeId, relationFiltered.edges, nodeById],
  );
  const selectedEdgeProbe = useMemo(
    () => (selectedEdge ? edgeProbeAttribution(selectedEdge, nodeById) : null),
    [selectedEdge, nodeById],
  );
  const selectedEdgeRelation = useMemo(
    () => (selectedEdge ? relationOfEdge(selectedEdge, nodeById) : null),
    [selectedEdge, nodeById],
  );
  const probeSummary = useMemo(
    () => probeAttributionSummary(relationFiltered.edges, nodeById),
    [relationFiltered.edges, nodeById],
  );
  // 默认视图的“访问关系清单”：选中节点/关系前即可直接按行查阅与点选，不必点细线
  const relationIndex = useMemo(() => {
    const sorted = [...relationFiltered.edges].sort(
      (a, b) =>
        b.alert_count - a.alert_count ||
        b.bytes - a.bytes ||
        edgeKeyOf(a).localeCompare(edgeKeyOf(b)),
    );
    const items = sorted.slice(0, RELATION_INDEX_LIMIT).map((raw) => {
      const key = edgeKeyOf(raw);
      const edge = edgeByKey.get(key) ?? raw;
      const s = nodeById.get(edge.source);
      const t = nodeById.get(edge.target);
      return {
        edge,
        key,
        sourceName: s ? nodeDisplayName(s) : edge.source,
        targetName: t ? nodeDisplayName(t) : edge.target,
        relation: relationOfEdge(edge, nodeById),
        probe: edgeProbeAttribution(edge, nodeById),
      };
    });
    return { items, total: sorted.length };
  }, [relationFiltered.edges, edgeByKey, nodeById]);

  const selectNode = useCallback((id: string) => setSelected({ type: 'node', id }), []);
  const selectEdge = useCallback((edge: TopologyEdge) => setSelected({ type: 'edge', key: edgeKeyOf(edge) }), []);
  const drillNode = useCallback(
    (node: TopologyNode) => {
      const assetId = assetIdFromNode(node);
      if (assetId) navigate(`/assets/${assetId}`);
      else if (node.ip) navigate(`/search?q=${encodeURIComponent(`ip:${node.ip}`)}`);
    },
    [navigate],
  );

  const activeMotion = !reduced && !paused;
  const relationLabel = relationFilter === 'all' ? '' : RELATION_META[relationFilter].label;
  const loading = topoQ.isLoading && !data;
  const error = topoQ.isError && !data ? (topoQ.error instanceof Error ? topoQ.error.message : '拓扑数据加载失败') : null;
  const degraded = Boolean(data?.degraded);
  const meta = data?.meta;

  return (
    <div className="tj-topology-page flex h-full min-h-0 flex-col gap-3" data-testid="topology-page">
      <ScreenHeader
        eyebrow="SCREEN · 02 / TOPOLOGY"
        title="网络拓扑"
        description="3D 访问关系场景：外部端点、内部资产与采集探针沿分层轨道排布，拖拽可旋转视角，Shift / 右键拖拽可平移。方向箭头表示访问方向，线越粗流量越大，红色流光为涉警；点击节点可在右侧查看全部关联 IP、关系类型、流量、会话、告警与探针归属，搜索 IP / 资产 / 探针可直接聚焦。"
      >
        <label className="relative flex h-8 items-center">
          <Search size={13} className="pointer-events-none absolute left-2.5 text-ink-4" aria-hidden />
          <input
            type="text"
            value={subnetInput}
            onChange={(e) => setSubnetInput(e.target.value)}
            placeholder="搜索 IP / 资产 / 探针 / 网段"
            title="支持 IPv4 网段前缀（如 10.10.）过滤；也可按 IP、资产名、主机名、探针名搜索，命中后带出直接关联节点"
            aria-label="按网段或 IP 过滤拓扑"
            className="h-8 w-[228px] rounded-md border border-line-1 bg-bg-2/80 pl-7 pr-2 font-mono text-[11px] text-ink-1 placeholder:text-ink-4 focus:border-cyan-500 focus:outline-none"
          />
        </label>
        <button
          type="button"
          onClick={() => setIncludeProbes((v) => !v)}
          aria-pressed={includeProbes}
          title="是否在拓扑中包含采集探针节点"
          className={cn(
            'inline-flex h-8 items-center rounded-md border px-2.5 text-caption transition-colors focus-visible:outline-none',
            includeProbes
              ? 'border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_12%,transparent)] text-gold-500'
              : 'border-line-1 text-ink-3 hover:border-line-2 hover:text-ink-1',
          )}
        >
          含探针
        </button>
        <BackendFreshness
          sources={[data]}
          fallbackUpdatedAt={topoQ.dataUpdatedAt || null}
          isError={topoQ.isError}
          loading={loading}
        />
        <ScreenWindowSwitch
          value={win}
          onChange={(w: ScreenWindow) => setWin(w)}
          disabled={paused}
        />
        <Button
          variant={paused ? 'primary' : 'secondary'}
          size="sm"
          icon={paused ? <Play size={13} aria-hidden /> : <Pause size={13} aria-hidden />}
          onClick={togglePause}
          disabled={!data}
        >
          {paused ? '恢复实时' : '暂停实时'}
        </Button>
        <button
          type="button"
          onClick={toggleFullscreen}
          className="flex h-8 w-8 items-center justify-center rounded-md border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
          aria-label={isFullscreen ? '退出全屏' : '进入全屏'}
          title={isFullscreen ? '退出全屏' : '进入全屏'}
        >
          {isFullscreen ? <Minimize2 size={14} aria-hidden /> : <Maximize2 size={14} aria-hidden />}
        </button>
      </ScreenHeader>

      <div className="tj-screen-grid tj-topology-layout-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12">
        {/* 图谱主面板 */}
        <ScreenPanel
          title="访问关系图"
          eyebrow="ACCESS GRAPH"
          subtitle={
            loading
              ? undefined
              : `${formatNumber(relationFiltered.nodes.length)} 节点 · ${formatNumber(relationFiltered.edges.length)} 条关系`
          }
          className="col-span-1 min-h-[620px] sm:min-h-[680px] xl:col-span-8 xl:min-h-[620px]"
          bodyClassName="flex min-h-0 flex-1 flex-col"
          actions={
            <div className="flex items-center gap-2">
              {paused ? (
                <ScreenBadge tone="gold" dot title="画面已冻结；后台仍保持 15s 同步与 WS 事件监听">
                  已暂停 · 截至 {frozenAt ? frozenAt.toLocaleTimeString('zh-CN', { hour12: false }) : '—'}
                </ScreenBadge>
              ) : (
                <ScreenBadge tone="cyan" dot>
                  实时更新
                </ScreenBadge>
              )}
              {degraded ? <ScreenBadge tone="gold">降级数据</ScreenBadge> : null}
              {meta?.truncated ? (
                <ScreenBadge tone="muted" title={`节点数超过上限 ${meta.max_nodes ?? 80}，仅展示按重要度排序的前 ${meta.max_nodes ?? 80} 个节点`}>
                  已截断 Top {meta.max_nodes ?? 80}
                </ScreenBadge>
              ) : null}
              {selected ? (
                <button
                  type="button"
                  onClick={() => setSelected(null)}
                  className="inline-flex items-center gap-1 text-caption text-ink-3 transition-colors hover:text-cyan-400 focus-visible:outline-none"
                >
                  <RotateCcw size={12} aria-hidden /> 清除选中
                </button>
              ) : null}
            </div>
          }
          data-testid="topology-graph-panel"
        >
          {error ? (
            <ScreenError message={error} onRetry={() => void topoQ.refetch()} retrying={topoQ.isFetching} />
          ) : loading ? (
            <div className="flex h-full items-center justify-center"><ScreenSkeleton rows={6} className="w-[520px]" /></div>
          ) : filtered.nodes.length === 0 ? (
            <ScreenEmpty
              icon={<Network size={18} />}
              title={subnet ? '网段过滤未匹配到节点' : '暂无访问关系数据'}
              description={
                subnet
                  ? `没有匹配「${subnet}」的 IP、资产名、主机名或探针；清空搜索可查看完整拓扑。`
                  : '当前时间窗内没有可用的流量访问关系；切换时间窗或等待采集数据接入。'
              }
              action={
                subnet ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    icon={<RotateCcw size={12} aria-hidden />}
                    onClick={() => setSubnetInput('')}
                  >
                    清空过滤
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <div
                className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-line-1 px-3 py-2"
                data-testid="topology-relation-filter"
                role="group"
                aria-label="按访问关系类型筛选"
              >
                <span className="mr-1 font-mono text-[10px] tracking-[0.08em] text-ink-4">访问关系</span>
                <button
                  type="button"
                  aria-pressed={relationFilter === 'all'}
                  onClick={() => setRelationFilter('all')}
                  className={cn(
                    'inline-flex h-6 items-center gap-1 rounded-full border px-2.5 font-mono text-[10px] transition-colors focus-visible:outline-none',
                    relationFilter === 'all'
                      ? 'border-cyan-500 bg-[color-mix(in_srgb,var(--tj-cyan-500)_16%,transparent)] text-cyan-400'
                      : 'border-line-1 text-ink-3 hover:border-line-2 hover:text-ink-1',
                  )}
                >
                  全部 <span className="text-ink-4">{filtered.edges.length}</span>
                </button>
                {RELATION_ORDER.map((relation) => {
                  const meta = RELATION_META[relation];
                  const active = relationFilter === relation;
                  return (
                    <button
                      key={relation}
                      type="button"
                      aria-pressed={active}
                      title={meta.description}
                      onClick={() => setRelationFilter(relation)}
                      style={
                        active
                          ? {
                              borderColor: meta.accent,
                              color: meta.accent,
                              backgroundColor: `color-mix(in srgb, ${meta.accent} 14%, transparent)`,
                            }
                          : undefined
                      }
                      className={cn(
                        'inline-flex h-6 items-center gap-1 rounded-full border px-2.5 font-mono text-[10px] transition-colors focus-visible:outline-none',
                        !active && 'border-line-1 text-ink-3 hover:border-line-2 hover:text-ink-1',
                      )}
                    >
                      {meta.label}
                      <span className={active ? '' : 'text-ink-4'}>{relationCounts[relation]}</span>
                    </button>
                  );
                })}
              </div>
              {subnet ? (
                <div
                  className="flex shrink-0 flex-wrap items-center gap-x-2 gap-y-1 border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-cyan-500)_6%,transparent)] px-3 py-1.5 text-[11px] leading-snug text-ink-3"
                  data-testid="topology-search-note"
                  role="status"
                >
                  <Search size={12} className="shrink-0 text-cyan-400" aria-hidden />
                  {filtered.mode === 'focus' ? (
                    <span className="min-w-0">
                      聚焦<span className="mx-0.5 font-mono text-ink-1">“{truncateText(subnet, 24)}”</span>：命中
                      <span className="tj-nums mx-1 font-mono text-cyan-400">{formatNumber(filtered.matchedIds.size)}</span>个节点，带出
                      <span className="tj-nums mx-1 font-mono text-cyan-400">{formatNumber(filtered.contextIds.size)}</span>个直接关联节点 · {formatNumber(filtered.edges.length)} 条关系
                    </span>
                  ) : (
                    <span className="min-w-0">
                      网段过滤<span className="mx-0.5 font-mono text-ink-1">“{truncateText(subnet, 24)}”</span>：{formatNumber(filtered.nodes.length)} 个节点 · {formatNumber(filtered.edges.length)} 条关系
                      <span className="ml-1 text-ink-4">（仅保留两端都在网段内的关系）</span>
                    </span>
                  )}
                  <button
                    type="button"
                    onClick={() => setSubnetInput('')}
                    className="ml-auto inline-flex h-5 shrink-0 items-center gap-1 rounded-sm border border-line-1 px-1.5 text-[10px] text-ink-3 transition-colors hover:border-cyan-500 hover:text-cyan-400 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                  >
                    <RotateCcw size={10} aria-hidden /> 清空搜索
                  </button>
                </div>
              ) : null}
              <div
                className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1.5 border-b border-line-1 px-3 py-2 font-mono text-[10px] text-ink-3"
                data-testid="topology-legend"
              >
                <span className="inline-flex items-center gap-1.5">
                  <span className="tj-topology-legend-dot tj-topology-legend-dot--external" aria-hidden /> 外部端点
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="tj-topology-legend-dot tj-topology-legend-dot--internal" aria-hidden /> 内部资产
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="tj-topology-legend-dot tj-topology-legend-dot--probe" aria-hidden /> 采集探针
                </span>
                <span className="h-3 w-px bg-line-1" aria-hidden />
                <span className="inline-flex items-center gap-1.5">
                  <span className="tj-topology-legend-line tj-topology-legend-line--thin" aria-hidden />
                  <span className="tj-topology-legend-line tj-topology-legend-line--thick" aria-hidden />
                  流量由小到大
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="tj-topology-legend-line tj-topology-legend-line--risk" aria-hidden /> 涉警关系（流光）
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden>→</span> 箭头 = 访问方向
                </span>
                <span className="inline-flex items-center gap-1.5">节点色 = 风险等级 / 类型</span>
                <span className="tj-topology-legend__hint ml-auto text-ink-4">
                  左键拖拽旋转 · Shift / 右键拖拽平移 · 方向键旋转 · Shift + 方向键平移 · ＋ / － 或 Ctrl + 滚轮缩放 · 0 复位 · 普通滚轮滚动页面
                </span>
              </div>
              {relationFiltered.nodes.length === 0 ? (
                <div className="flex min-h-0 flex-1 items-center justify-center">
                  <ScreenEmpty
                    icon={<Network size={18} />}
                    title={`暂无${relationLabel}访问关系`}
                    description={
                      relationLabel
                        ? `当前过滤范围内没有「${relationLabel}」访问关系；切换到“全部”或调整搜索 / 网段过滤。`
                        : '当前过滤范围内暂无可展示的访问关系。'
                    }
                    action={
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<RotateCcw size={12} aria-hidden />}
                        onClick={() => {
                          setSubnetInput('');
                          setRelationFilter('all');
                        }}
                      >
                        清空过滤
                      </Button>
                    }
                  />
                </div>
              ) : (
                <div className="tj-topology-graph-host relative min-h-[480px] flex-1 sm:min-h-[520px]">
                  <TopologyGraph
                    nodes={relationFiltered.nodes}
                    edges={relationFiltered.edges}
                    selected={selected}
                    onSelectNode={selectNode}
                    onSelectEdge={selectEdge}
                    onDrillNode={drillNode}
                    activeMotion={activeMotion}
                    scopeKey={scopeKey}
                  />
                </div>
              )}
            </>
          )}
        </ScreenPanel>

        {/* 右侧详情与统计 */}
        <div className="tj-topology-side col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-4">
          {/* 选择详情：未选中时直接展示可点选的访问关系清单，不必先点细线 */}
          <ScreenPanel
            title={selectedNode ? '节点详情' : selectedEdge ? '关系详情' : '选择节点或关系'}
            eyebrow="INSPECTOR"
            tone="cyan"
            className="min-h-[320px] flex-none xl:flex-[2.2]"
            bodyClassName="tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-3 pb-3"
            data-testid="topology-inspector-panel"
          >
            {selectedNode ? (
              <div className="flex flex-col gap-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate font-display text-[17px] font-semibold text-ink-1" title={selectedNode.label}>
                      {selectedNode.label || selectedNode.ip || selectedNode.id}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5">
                      <ScreenBadge tone={selectedNode.kind === 'probe' ? 'gold' : isAssetNode(selectedNode) ? 'cyan' : 'muted'}>
                        {nodeKindLabel(selectedNode)}
                      </ScreenBadge>
                      {selectedNode.alert_count > 0 ? (
                        <ScreenBadge tone="danger" dot>
                          告警 {selectedNode.alert_count}
                        </ScreenBadge>
                      ) : null}
                      {selectedNode.is_internal === false ? <ScreenBadge tone="muted">外部</ScreenBadge> : null}
                    </div>
                  </div>
                  {typeof selectedNode.risk_score === 'number' ? <RiskScore score={selectedNode.risk_score} size="md" /> : null}
                </div>

                {selectedNeighbors.length > 0 ? (
                  <div className="flex flex-col gap-1.5" data-testid="topology-neighbor-list">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[10px] uppercase tracking-wider text-ink-4">关联访问</span>
                      <span className="text-right text-[10px] text-ink-4">
                        共 <span className="tj-nums font-mono text-ink-2">{formatNumber(selectedNeighbors.length)}</span> 条 · 点关系看详情，点箭头切换对端
                      </span>
                    </div>
                    <ul className="flex flex-col gap-1">
                      {selectedNeighbors.map((item) => {
                        const peer = item.peer;
                        const peerName = nodeDisplayName(peer);
                        const outgoing = item.direction === 'outgoing';
                        const isCurrentEdge = selectedEdgeKey === item.key;
                        return (
                          <li key={item.key} className="flex items-stretch gap-1">
                            <button
                              type="button"
                              data-testid={'topology-neighbor-' + item.key}
                              data-direction={item.direction}
                              aria-pressed={isCurrentEdge}
                              onClick={() => selectEdge(item.edge)}
                              className={cn(
                                'group min-w-0 flex-1 rounded-sm border px-2 py-1.5 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                                isCurrentEdge
                                  ? 'border-cyan-500 bg-[color-mix(in_srgb,var(--tj-cyan-500)_10%,transparent)]'
                                  : 'border-line-1 bg-bg-2/50 hover:border-cyan-500/60 hover:bg-bg-3/60',
                              )}
                            >
                              <span className="flex min-w-0 items-center gap-1.5">
                                <span
                                  className="inline-flex h-[18px] shrink-0 items-center gap-0.5 rounded-[3px] px-1 text-[10px] font-semibold"
                                  style={{
                                    color: outgoing ? 'var(--tj-cyan-500)' : 'var(--tj-gold-500)',
                                    background: outgoing
                                      ? 'color-mix(in srgb, var(--tj-cyan-500) 13%, transparent)'
                                      : 'color-mix(in srgb, var(--tj-gold-500) 13%, transparent)',
                                  }}
                                >
                                  {outgoing ? <ArrowUpRight size={11} aria-hidden /> : <ArrowDownLeft size={11} aria-hidden />}
                                  {outgoing ? '访问' : '被访问'}
                                </span>
                                <span className="min-w-0 truncate text-[12px] font-medium text-ink-1" title={peerName}>{peerName}</span>
                                {peer.ip && peer.ip !== peerName ? (
                                  <span className="shrink-0 font-mono text-[10.5px] text-ink-3">{peer.ip}</span>
                                ) : null}
                                <span className="ml-auto shrink-0 rounded-[3px] border border-line-1 px-1 py-px font-mono text-[9.5px] text-ink-3">{item.relationLabel}</span>
                              </span>
                              <span className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-ink-3">
                                <span className="tj-nums text-ink-2">{formatBytes(item.edge.bytes)}</span>
                                <span className="tj-nums">会话 {formatNumber(item.edge.flows)}</span>
                                {item.edge.alert_count > 0 ? (
                                  <span className="tj-nums text-cinnabar-400">涉警 {formatNumber(item.edge.alert_count)}</span>
                                ) : null}
                                <span
                                  className={cn('inline-flex items-center gap-1', !item.probe.attributed && 'text-ink-4')}
                                  style={item.probe.attributed ? { color: 'var(--tj-gold-500)' } : undefined}
                                  data-probe-status={item.probe.status}
                                >
                                  <Radar size={10} className="shrink-0" aria-hidden />
                                  {item.probe.label}
                                </span>
                              </span>
                            </button>
                            <button
                              type="button"
                              aria-label={'切换到节点 ' + peerName}
                              title={(outgoing ? '切换到目的节点 ' : '切换到源节点 ') + peerName}
                              onClick={() => selectNode(peer.id)}
                              className="inline-flex w-7 shrink-0 items-center justify-center rounded-sm border border-line-1 bg-bg-2/50 text-ink-4 transition-colors hover:border-cyan-500 hover:text-cyan-400 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                            >
                              <ChevronRight size={13} aria-hidden />
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                ) : null}

                <dl className="grid grid-cols-[72px_minmax(0,1fr)] gap-x-2 gap-y-1.5 rounded-md border border-line-1 bg-bg-2/60 p-2.5 text-caption">
                  <dt className="text-ink-4">IP 地址</dt>
                  <dd className="truncate font-mono text-ink-1">{selectedNode.ip || '—'}</dd>
                  <dt className="text-ink-4">主机名</dt>
                  <dd className="truncate text-ink-2">{selectedNode.hostname || '—'}</dd>
                  <dt className="text-ink-4">资产类型</dt>
                  <dd className="truncate text-ink-2">{selectedNode.device_type || '—'}</dd>
                  <dt className="text-ink-4">风险等级</dt>
                  <dd className="text-ink-2">
                    {selectedNode.risk_level ? severityLabel(normalizeSeverity(selectedNode.risk_level)) : '—'}
                  </dd>
                  <dt className="text-ink-4">节点状态</dt>
                  <dd className="truncate text-ink-2">{selectedNode.status || '—'}</dd>
                  <dt className="text-ink-4">相关告警</dt>
                  <dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedNode.alert_count)}</dd>
                  <dt className="text-ink-4">节点 ID</dt>
                  <dd className="truncate font-mono text-ink-3">{selectedNode.id}</dd>
                </dl>

                <div className="flex flex-col gap-1.5">
                  {assetIdFromNode(selectedNode) ? (
                    <Button
                      variant="primary"
                      size="sm"
                      iconRight={<ArrowRight size={13} aria-hidden />}
                      onClick={() => navigate(`/assets/${assetIdFromNode(selectedNode)}`)}
                      className="w-full"
                    >
                      下钻资产档案
                    </Button>
                  ) : null}
                  {selectedNode.ip ? (
                    <>
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<Search size={13} aria-hidden />}
                        onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${selectedNode.ip}`)}`)}
                        className="w-full"
                      >
                        检索该 IP 的全流量
                      </Button>
                      <div className="grid grid-cols-2 gap-1.5">
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="topology-node-alerts"
                          onClick={() => navigate(drillSearchTarget('/alerts', selectedNode.ip!))}
                          className="w-full"
                        >
                          检索相关告警
                        </Button>
                        <Button
                          variant="secondary"
                          size="sm"
                          data-testid="topology-node-events"
                          onClick={() => navigate(drillSearchTarget('/events', selectedNode.ip!))}
                          className="w-full"
                        >
                          检索相关事件
                        </Button>
                      </div>
                      <Button
                        variant="secondary"
                        size="sm"
                        data-testid="topology-node-assets"
                        onClick={() => navigate(drillSearchTarget('/assets', selectedNode.ip!))}
                        className="w-full"
                      >
                        按 IP 检索资产
                      </Button>
                    </>
                  ) : null}
                </div>
              </div>
            ) : selectedEdge ? (
              (() => {
                const s = nodeById.get(selectedEdge.source);
                const t = nodeById.get(selectedEdge.target);
                const sev = selectedEdge.severity ? normalizeSeverity(selectedEdge.severity) : null;
                return (
                  <div className="flex flex-col gap-2.5">
                    <div className="rounded-md border border-line-1 bg-bg-2/60 p-2.5">
                      <div className="flex items-center gap-1.5 font-mono text-[12px] text-ink-1">
                        <span className="truncate" title={s?.ip || selectedEdge.source}>{s?.ip || s?.label || selectedEdge.source}</span>
                        <ArrowRight size={12} className="shrink-0 text-cyan-400" aria-hidden />
                        <span className="truncate" title={t?.ip || selectedEdge.target}>{t?.ip || t?.label || selectedEdge.target}</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        {selectedEdge.app_protocol ? <ScreenBadge tone="cyan">{selectedEdge.app_protocol}</ScreenBadge> : null}
                        {selectedEdge.protocol ? <ScreenBadge tone="muted">{selectedEdge.protocol}</ScreenBadge> : null}
                        {selectedEdge.direction ? <ScreenBadge tone="muted">{selectedEdge.direction}</ScreenBadge> : null}
                        {selectedEdge.alert_count > 0 ? (
                          <ScreenBadge tone="danger" dot>涉警 {selectedEdge.alert_count}</ScreenBadge>
                        ) : null}
                        {sev ? <SeverityBadge severity={sev} size="sm" /> : null}
                      </div>
                    </div>
                    <dl className="grid grid-cols-[72px_minmax(0,1fr)] gap-x-2 gap-y-1.5 rounded-md border border-line-1 bg-bg-2/60 p-2.5 text-caption">
                      <dt className="text-ink-4">流量</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatBytes(selectedEdge.bytes)}</dd>
                      <dt className="text-ink-4">会话数</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedEdge.flows)}</dd>
                      <dt className="text-ink-4">数据包</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedEdge.packets)}</dd>
                      <dt className="text-ink-4">相关告警</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedEdge.alert_count)}</dd>
                      <dt className="text-ink-4">关系类型</dt>
                      <dd className="text-ink-2" data-testid="topology-edge-relation">
                        {selectedEdgeRelation ? (
                          <>
                            <span className="font-medium text-ink-1">{RELATION_META[selectedEdgeRelation].label}</span>
                            <span className="ml-1.5 text-[11px] text-ink-3">{RELATION_META[selectedEdgeRelation].description}</span>
                          </>
                        ) : '—'}
                      </dd>
                      <dt className="text-ink-4">探针归属</dt>
                      <dd className="flex min-w-0 items-start gap-1 text-ink-2" data-testid="topology-edge-probe">
                        <Radar
                          size={11}
                          className={cn('mt-[3px] shrink-0', !selectedEdgeProbe?.attributed && 'text-ink-4')}
                          style={selectedEdgeProbe?.attributed ? { color: 'var(--tj-gold-500)' } : undefined}
                          aria-hidden
                        />
                        <span className="min-w-0 break-words">
                          {selectedEdgeProbe ? (selectedEdgeProbe.attributed ? selectedEdgeProbe.detail : selectedEdgeProbe.label) : '—'}
                        </span>
                      </dd>
                    </dl>
                    {selectedEdgeProbe && !selectedEdgeProbe.attributed ? (
                      <p
                        className="rounded-sm border border-dashed border-line-1 px-2 py-1.5 text-[10.5px] leading-relaxed text-ink-4"
                        data-testid="topology-edge-probe-note"
                      >
                        拓扑接口未返回该流量的采集探针归属；仅当关系端点本身就是采集探针时可确认归属，前端不做推测。
                      </p>
                    ) : null}
                    <div className="flex flex-col gap-1.5">
                      {s ? (
                        <Button variant="secondary" size="sm" icon={<Crosshair size={13} aria-hidden />} onClick={() => selectNode(s.id)} className="w-full">
                          查看源节点 · {truncateText(s.ip || s.label || s.id, 18)}
                        </Button>
                      ) : null}
                      {t ? (
                        <Button variant="secondary" size="sm" icon={<Crosshair size={13} aria-hidden />} onClick={() => selectNode(t.id)} className="w-full">
                          查看目的节点 · {truncateText(t.ip || t.label || t.id, 18)}
                        </Button>
                      ) : null}
                      {(s?.ip || t?.ip) ? (
                        <>
                          <Button
                            variant="primary"
                            size="sm"
                            iconRight={<ArrowRight size={13} aria-hidden />}
                            onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${s?.ip || t?.ip || ''}`)}`)}
                            className="w-full"
                          >
                            下钻该会话全流量
                          </Button>
                          <div className="grid grid-cols-2 gap-1.5">
                            <Button
                              variant="secondary"
                              size="sm"
                              data-testid="topology-edge-alerts"
                              onClick={() => navigate(drillSearchTarget('/alerts', s?.ip || t?.ip || ''))}
                              className="w-full"
                            >
                              按 IP 查告警
                            </Button>
                            <Button
                              variant="secondary"
                              size="sm"
                              data-testid="topology-edge-events"
                              onClick={() => navigate(drillSearchTarget('/events', s?.ip || t?.ip || ''))}
                              className="w-full"
                            >
                              按 IP 查事件
                            </Button>
                          </div>
                        </>
                      ) : null}
                    </div>
                  </div>
                );
              })()
            ) : relationIndex.items.length === 0 ? (
              <ScreenEmpty
                icon={<Crosshair size={18} />}
                title="点击图中节点或连线"
                description="当前关系筛选范围内没有可列出的访问关系；切换关系类型或清空搜索后可在此直接点选。"
                className="min-h-[180px]"
              />
            ) : (
              <div className="flex flex-col gap-2" data-testid="topology-relation-list">
                <div className="flex items-center justify-between gap-2">
                  <div className="font-mono text-[10px] uppercase tracking-wider text-ink-4">
                    访问关系清单
                    <span className="tj-nums ml-1.5 text-ink-3">{formatNumber(relationIndex.total)} 条</span>
                  </div>
                  <span className="text-[10px] text-ink-4">按告警 → 流量排序</span>
                </div>
                <div
                  className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-sm border border-line-1 bg-bg-2/50 px-2 py-1.5 text-[10.5px] leading-snug text-ink-3"
                  data-testid="topology-probe-summary"
                >
                  <Radar size={11} className="shrink-0 text-ink-4" aria-hidden />
                  <span>
                    探针可直接归属
                    <span className="tj-nums mx-1 font-mono" style={{ color: 'var(--tj-gold-500)' }}>{formatNumber(probeSummary.attributed)}</span>条
                    <span className="mx-1.5 text-ink-4">·</span>
                    未提供归属
                    <span className="tj-nums mx-1 font-mono text-ink-2">{formatNumber(probeSummary.unattributed)}</span>条
                  </span>
                  {probeSummary.probes.length > 0 ? (
                    <span className="text-ink-4">（可确认探针：{probeSummary.probes.join('、')}）</span>
                  ) : null}
                </div>
                <ul className="flex flex-col gap-1">
                  {relationIndex.items.map((item) => {
                    const relationLabel = item.relation ? RELATION_META[item.relation].label : '未知';
                    return (
                      <li key={item.key}>
                        <button
                          type="button"
                          data-testid={'topology-relation-' + item.key}
                          onClick={() => selectEdge(item.edge)}
                          className="group flex w-full flex-col gap-1 rounded-sm border border-line-1 bg-bg-2/50 px-2 py-1.5 text-left transition-colors hover:border-cyan-500/60 hover:bg-bg-3/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                        >
                          <span className="flex w-full min-w-0 items-center gap-1.5">
                            <span className="min-w-0 truncate font-mono text-[12px] font-medium text-ink-1" title={item.sourceName}>{item.sourceName}</span>
                            <ArrowRight size={11} className="shrink-0 text-ink-4 transition-transform group-hover:translate-x-0.5 group-hover:text-cyan-400" aria-hidden />
                            <span className="min-w-0 truncate font-mono text-[12px] font-medium text-ink-1" title={item.targetName}>{item.targetName}</span>
                            <span className="ml-auto shrink-0 rounded-[3px] border border-line-1 px-1 py-px font-mono text-[9.5px] text-ink-3">{relationLabel}</span>
                          </span>
                          <span className="flex w-full flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[10px] text-ink-3">
                            <span className="tj-nums text-ink-2">{formatBytes(item.edge.bytes)}</span>
                            <span className="tj-nums">会话 {formatNumber(item.edge.flows)}</span>
                            {item.edge.alert_count > 0 ? (
                              <span className="tj-nums text-cinnabar-400">涉警 {formatNumber(item.edge.alert_count)}</span>
                            ) : null}
                            <span
                              className={cn('ml-auto inline-flex min-w-0 items-center gap-1', !item.probe.attributed && 'text-ink-4')}
                              style={item.probe.attributed ? { color: 'var(--tj-gold-500)' } : undefined}
                              data-probe-status={item.probe.status}
                            >
                              <Radar size={10} className="shrink-0" aria-hidden />
                              <span className="truncate">{item.probe.label}</span>
                            </span>
                          </span>
                        </button>
                      </li>
                    );
                  })}
                </ul>
                {relationIndex.total > relationIndex.items.length ? (
                  <p className="text-[10.5px] leading-snug text-ink-4" data-testid="topology-relation-list-more">
                    仅列出前 {relationIndex.items.length} 条（共 {formatNumber(relationIndex.total)} 条）；可用上方关系类型或搜索缩小范围，或在图中点选节点查看其全部关联访问。
                  </p>
                ) : null}
                <p className="text-[10.5px] leading-snug text-ink-4">
                  <span>点击图中节点或连线</span>，或在清单中直接选择关系；上方关系筛选会同步裁剪这里与图中的内容。
                </p>
              </div>
            )}
          </ScreenPanel>

          {/* 风险节点：紧凑标签，仅作快速定位；详细告警与下钻在选中节点后查看 */}
          <ScreenPanel
            title="风险节点"
            subtitle="按告警数"
            tone="danger"
            className="shrink-0"
            bodyClassName="tj-screen-scroll min-h-0 overflow-y-auto px-2.5 pb-2"
            actions={<ScreenBadge tone="danger">{formatNumber(riskNodes.length)}</ScreenBadge>}
          >
            {loading ? (
              <ScreenSkeleton rows={2} />
            ) : riskNodes.length === 0 ? (
              <ScreenEmpty title="暂无涉警节点" icon={<ShieldAlert size={18} />} description="当前过滤范围内的节点没有关联告警。" className="min-h-[92px]" />
            ) : (
              <div className="flex flex-wrap gap-1" data-testid="topology-risk-chips">
                {riskNodes.map((n) => (
                  <button
                    key={n.id}
                    type="button"
                    onClick={() => selectNode(n.id)}
                    title={nodeDisplayName(n) + ' · ' + nodeKindLabel(n) + ' · 告警 ' + n.alert_count}
                    className={cn(
                      'inline-flex h-6 max-w-full items-center gap-1 rounded-sm border border-line-1 bg-bg-2/60 px-1.5 text-[11px] text-ink-2 transition-colors hover:border-cyan-500/70 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                      selected?.type === 'node' && selected.id === n.id && 'border-cyan-500 bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)] text-ink-1',
                    )}
                  >
                    <span className="h-1.5 w-1.5 shrink-0 rotate-45 rounded-[1px]" style={{ background: nodeAccent(n) }} aria-hidden />
                    <span className="max-w-[132px] truncate font-mono">{n.ip || n.label || n.id}</span>
                    <span className="tj-nums shrink-0 font-mono text-[10px] text-cinnabar-400">{n.alert_count}</span>
                  </button>
                ))}
              </div>
            )}
          </ScreenPanel>

          {/* 流量关系 Top */}
          <ScreenPanel
            title="流量关系 Top"
            subtitle="按字节数"
            tone="gold"
            className="min-h-[140px] flex-1"
            bodyClassName="tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-2.5 pb-2"
            data-testid="topology-top-edges-panel"
          >
            {loading ? (
              <ScreenSkeleton rows={4} />
            ) : topEdges.length === 0 ? (
              <ScreenEmpty title="暂无流量关系" icon={<Network size={18} />} className="min-h-[120px]" />
            ) : (
              <ul className="flex flex-col gap-1">
                {topEdges.map((e) => {
                  const s = nodeById.get(e.source);
                  const t = nodeById.get(e.target);
                  const k = edgeKeyOf(e);
                  return (
                    <li key={k}>
                      <button
                        type="button"
                        onClick={() => selectEdge(e)}
                        className={cn(
                          'flex w-full flex-col gap-0.5 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                          selected?.type === 'edge' && selected.key === k && 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)]',
                        )}
                      >
                        <span className="flex items-center justify-between gap-2">
                          <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-ink-2">
                            {(s?.ip || s?.label || e.source)} <span className="text-cyan-400">→</span> {(t?.ip || t?.label || e.target)}
                          </span>
                          <span className="tj-nums shrink-0 font-mono text-[11px] text-ink-1">{formatBytes(e.bytes)}</span>
                        </span>
                        <span className="flex items-center gap-2 text-[10px] text-ink-4">
                          {e.app_protocol ? <span className="text-cyan-400">{e.app_protocol}</span> : null}
                          <span>会话 {formatNumber(e.flows)}</span>
                          {e.alert_count > 0 ? <span className="text-cinnabar-400">涉警 {e.alert_count}</span> : null}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </ScreenPanel>
        </div>
      </div>

      {/* 底部状态提示（仅在暂停时显示时间戳与恢复提示） */}
      {paused && frozenAt ? (
        <div className="pointer-events-none absolute" aria-live="polite">
          <span className="sr-only">画面已暂停，数据截至 {frozenAt.toISOString()}</span>
        </div>
      ) : null}
    </div>
  );
}
