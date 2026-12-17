import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowRight,
  Crosshair,
  Maximize2,
  Minimize2,
  Network,
  Pause,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import {
  CHART_BG_2,
  CHART_CINNABAR,
  CHART_CYAN,
  CHART_CYAN_LIGHT,
  CHART_GOLD,
  CHART_TEXT_2,
  chartAnimation,
  type EChartClickParams,
  type EChartInstance,
  type TjChartOption,
} from '@/charts';
import { Button } from '@/components/ui/Button';
import { RiskScore } from '@/components/domain/RiskScore';
import { SeverityBadge, normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { useDebouncedValue } from '@/hooks/useDebouncedValue';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber, formatRelativeTime } from '@/lib/format';
import type { ScreenWindow, TopologyEdge, TopologyNode, TopologyResponse } from '@/types/screen';
import {
  ScreenBadge,
  ScreenEmpty,
  ScreenError,
  ScreenFreshness,
  ScreenHeader,
  ScreenPanel,
  ScreenSkeleton,
  ScreenWindowSwitch,
} from './components/ScreenUI';
import { ScreenChart } from './components/ScreenChart';
import { ViewportControls } from './components/ViewportControls';
import { usePrefersReducedMotion, useScreenLive, useScreenWindow } from './hooks';
import { screenQueryRefetchInterval } from './realtime';
import {
  escapeHtml,
  severityHex,
  tooltipRow,
  tooltipTitle,
  truncateText,
} from './utils';

// 图形坐标空间（抽象布局单位：中心点与环半径；ECharts 自适应容器尺寸）
const CX = 660;
const CY = 380;
const R_PROBE = 84;
const R_ASSET = 222;
const R_EXTERNAL = 336;

type Selection =
  | { type: 'node'; id: string }
  | { type: 'edge'; key: string }
  | null;

interface PositionedNode {
  node: TopologyNode;
  x: number;
  y: number;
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

function isAssetNode(n: TopologyNode): boolean {
  return n.kind === 'asset' || (n.kind !== 'probe' && n.is_internal === true);
}

function edgeKey(e: { source: string; target: string }): string {
  return `${e.source}->${e.target}`;
}

/** 节点风险色：有告警/风险等级按严重级着色，否则按节点类型着色 */
function nodeColor(n: TopologyNode): string {
  if (typeof n.risk_level === 'string' && n.risk_level) {
    const sev = normalizeSeverity(n.risk_level);
    if (sev !== 'info' || n.risk_level === 'info') return severityHex(sev);
  }
  if (n.alert_count > 0) {
    if (n.alert_count >= 10) return severityHex('critical');
    if (n.alert_count >= 3) return severityHex('high');
    return severityHex('medium');
  }
  if (n.kind === 'probe') return CHART_GOLD;
  if (isAssetNode(n)) return CHART_CYAN;
  return 'var(--tj-sev-info)';
}

function nodeKindLabel(n: TopologyNode): string {
  if (n.kind === 'probe') return '采集探针';
  if (n.kind === 'asset') return '内部资产';
  return n.is_internal ? '内部节点' : '外部节点';
}

function nodeDisplayLabel(n: TopologyNode): string {
  const base = n.label || n.hostname || n.ip || n.id;
  return truncateText(base, 18);
}

/** 资产节点 id 形如 asset:<id>，解析失败返回 null */
function assetIdFromNode(n: TopologyNode): string | null {
  if (n.kind !== 'asset') return null;
  const m = /^asset:(.+)$/.exec(n.id);
  return m ? m[1] : null;
}

/**
 * 环形确定性布局：
 *  - 探针：最内环；资产：中环；外部节点：外环。
 *  - 外环节点按与其关联最强的资产角度就近分布（减少连线交叉）。
 *  - 单节点置于中心。
 */
function layoutNodes(nodes: TopologyNode[], edges: TopologyEdge[]): Map<string, PositionedNode> {
  const result = new Map<string, PositionedNode>();
  const assets = nodes.filter(isAssetNode).sort((a, b) => b.alert_count - a.alert_count || a.id.localeCompare(b.id));
  const probes = nodes.filter((n) => n.kind === 'probe').sort((a, b) => a.id.localeCompare(b.id));
  const externals = nodes
    .filter((n) => !isAssetNode(n) && n.kind !== 'probe')
    .sort((a, b) => b.alert_count - a.alert_count || a.id.localeCompare(b.id));

  if (nodes.length === 1) {
    result.set(nodes[0].id, { node: nodes[0], x: CX, y: CY });
    return result;
  }

  const assetAngle = new Map<string, number>();
  const placeRing = (list: TopologyNode[], radius: number, start: number) => {
    if (list.length === 0) return;
    const step = (Math.PI * 2) / list.length;
    list.forEach((n, i) => {
      const a = start + i * step;
      assetAngle.set(n.id, a);
      result.set(n.id, { node: n, x: CX + Math.cos(a) * radius, y: CY + Math.sin(a) * radius });
    });
  };

  placeRing(assets, R_ASSET, -Math.PI / 2);
  placeRing(probes, R_PROBE, -Math.PI / 2);

  if (externals.length > 0) {
    // 外部节点按最强关联资产分组后在外环就近排布
    const assetIds = new Set(assets.map((a) => a.id));
    const bestAsset = new Map<string, { assetId: string; weight: number }>();
    for (const e of edges) {
      const pairs: Array<[string, string]> = [
        [e.source, e.target],
        [e.target, e.source],
      ];
      for (const [ext, asset] of pairs) {
        if (!assetIds.has(asset)) continue;
        const prev = bestAsset.get(ext);
        if (!prev || e.bytes > prev.weight) bestAsset.set(ext, { assetId: asset, weight: e.bytes });
      }
    }
    const groups = new Map<string, TopologyNode[]>();
    const loose: TopologyNode[] = [];
    for (const n of externals) {
      const b = bestAsset.get(n.id);
      if (b && assetAngle.has(b.assetId)) {
        const key = b.assetId;
        const list = groups.get(key) ?? [];
        list.push(n);
        groups.set(key, list);
      } else {
        loose.push(n);
      }
    }
    const spread = (list: TopologyNode[], center: number, width: number) => {
      const count = list.length;
      list.forEach((n, i) => {
        const a = count === 1 ? center : center - width / 2 + (width * i) / (count - 1);
        result.set(n.id, { node: n, x: CX + Math.cos(a) * R_EXTERNAL, y: CY + Math.sin(a) * R_EXTERNAL });
      });
    };
    for (const [assetId, list] of groups) {
      const center = assetAngle.get(assetId) ?? 0;
      spread(list, center, Math.min(Math.PI * 0.3, 0.2 * list.length));
    }
    if (loose.length > 0) {
      const step = (Math.PI * 2) / loose.length;
      loose.forEach((n, i) => {
        const a = -Math.PI / 2 + i * step + Math.PI / loose.length;
        result.set(n.id, { node: n, x: CX + Math.cos(a) * R_EXTERNAL, y: CY + Math.sin(a) * R_EXTERNAL });
      });
    }
  }
  return result;
}

function edgeWidth(bytes: number): number {
  if (!Number.isFinite(bytes) || bytes <= 0) return 0.8;
  return Math.max(0.8, Math.min(4.5, 0.7 + Math.log10(bytes + 1) * 0.62));
}

export default function TopologyPage() {
  const navigate = useNavigate();
  const [win, setWin] = useScreenWindow('realtime');
  const [includeProbes, setIncludeProbes] = useState(true);
  const [subnetInput, setSubnetInput] = useState('');
  const subnet = useDebouncedValue(subnetInput, 200).trim().toLowerCase();
  const [selected, setSelected] = useState<Selection>(null);
  const [frozen, setFrozen] = useState<TopologyResponse | null>(null);
  const [frozenAt, setFrozenAt] = useState<Date | null>(null);
  const paused = frozen !== null;
  const [isFullscreen, toggleFullscreen] = useFullscreen();
  const chartWrapRef = useRef<HTMLDivElement>(null);

  // ---- 详细查看：缩放 / 平移 / 复位 ----
  // ECharts graph 的 roam 状态保存在图表实例内。为了让“实时刷新不重置用户视角”，
  // 把最近一次 graphroam 的 zoom/center 记入 viewRef，并在下次 setOption 时回填；
  // 复位采用重建实例（resetNonce 进入 ScreenChart 的 key），确保 ECharts 内部中心点与缩放完全回到初始值。
  const reduced = usePrefersReducedMotion();
  const chartRef = useRef<EChartInstance | null>(null);
  const viewRef = useRef<{ zoom: number; center: number[] | null }>({ zoom: 1, center: null });
  const syncRafRef = useRef<number | null>(null);
  const [viewState, setViewState] = useState({ percent: 100, dirty: false });
  const [resetNonce, setResetNonce] = useState(0);
  const scopeKey = `${win}|${includeProbes ? 1 : 0}|${subnet}`;
  const lastScopeRef = useRef(scopeKey);
  if (lastScopeRef.current !== scopeKey) {
    lastScopeRef.current = scopeKey;
    viewRef.current = { zoom: 1, center: null };
  }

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
      const k = edgeKey(e);
      const prev = m.get(k);
      if (!prev || e.bytes > prev.bytes) m.set(k, e);
    }
    return m;
  }, [allEdges]);

  // 网段过滤：IP / 标签包含输入前缀，保留两端都在结果内的边
  const filtered = useMemo(() => {
    if (!subnet) return { nodes: allNodes, edges: allEdges };
    const nodes = allNodes.filter((n) => {
      const hay = `${n.ip ?? ''} ${n.label ?? ''} ${n.hostname ?? ''}`.toLowerCase();
      return hay.includes(subnet);
    });
    const ids = new Set(nodes.map((n) => n.id));
    const edges = allEdges.filter((e) => ids.has(e.source) && ids.has(e.target));
    return { nodes, edges };
  }, [allNodes, allEdges, subnet]);

  const positions = useMemo(() => layoutNodes(filtered.nodes, filtered.edges), [filtered.nodes, filtered.edges]);

  // 显示标签的节点：告警数最高或连接度最高的一批，避免标签重叠
  const labelNodeIds = useMemo(() => {
    const degree = new Map<string, number>();
    for (const e of filtered.edges) {
      degree.set(e.source, (degree.get(e.source) ?? 0) + 1);
      degree.set(e.target, (degree.get(e.target) ?? 0) + 1);
    }
    const ranked = [...filtered.nodes].sort((a, b) => {
      const scoreA = a.alert_count * 10 + (degree.get(a.id) ?? 0) + (a.importance ?? 0);
      const scoreB = b.alert_count * 10 + (degree.get(b.id) ?? 0) + (b.importance ?? 0);
      return scoreB - scoreA;
    });
    return new Set(ranked.slice(0, 14).map((n) => n.id));
  }, [filtered.nodes, filtered.edges]);

  const graphOption = useMemo<TjChartOption>(() => {
    const anim = chartAnimation(false);
    const nodeData = [...positions.values()].map(({ node: n, x, y }) => {
      const color = nodeColor(n);
      const isSel = selected?.type === 'node' && selected.id === n.id;
      const baseSize = n.kind === 'probe' ? 13 : isAssetNode(n) ? 13 : 11;
      const size = baseSize + Math.min(16, n.alert_count * 2) + (isAssetNode(n) ? Math.min(6, (n.importance ?? 0) * 6) : 0);
      return {
        id: n.id,
        nodeId: n.id,
        name: nodeDisplayLabel(n),
        x,
        y,
        symbol: n.kind === 'probe' ? 'roundRect' : isAssetNode(n) ? 'circle' : 'diamond',
        symbolSize: size,
        itemStyle: {
          color,
          borderColor: isSel ? 'var(--tj-chart-label)' : 'color-mix(in srgb, var(--tj-bg-0) 90%, transparent)',
          borderWidth: isSel ? 2.5 : 1,
          shadowBlur: n.alert_count > 0 ? 16 : 6,
          shadowColor: n.alert_count > 0 ? color : 'color-mix(in srgb, var(--tj-cyan-500) 35%, transparent)',
          opacity: selected && selected.type === 'edge' ? 0.7 : 1,
        },
        label: { show: isSel || labelNodeIds.has(n.id) },
      };
    });

    const linkData = filtered.edges
      .filter((e) => positions.has(e.source) && positions.has(e.target))
      .map((e) => {
        const k = edgeKey(e);
        const isSel = selected?.type === 'edge' && selected.key === k;
        const risky = e.alert_count > 0;
        return {
          edgeKey: k,
          source: e.source,
          target: e.target,
          lineStyle: {
            width: edgeWidth(e.bytes) + (isSel ? 1.5 : 0),
            color: isSel ? CHART_CYAN_LIGHT : risky ? 'color-mix(in srgb, var(--tj-cinnabar-500) 62%, transparent)' : 'color-mix(in srgb, var(--tj-cyan-500) 24%, transparent)',
            opacity: isSel ? 1 : risky ? 0.85 : 0.7,
            curveness: 0.12,
          },
        };
      });

    return {
      ...anim,
      backgroundColor: 'transparent',
      tooltip: {
        backgroundColor: 'var(--tj-chart-tooltip-bg)',
        borderColor: 'var(--tj-chart-tooltip-border)',
        borderWidth: 1,
        padding: [8, 10],
        confine: true,
        textStyle: { color: 'var(--tj-text-1)', fontSize: 12 },
        extraCssText: 'box-shadow:0 8px 24px var(--tj-chart-tooltip-shadow);border-radius:6px;',
        formatter: (params: unknown) => {
          const p = params as { dataType?: string; data?: { nodeId?: string; edgeKey?: string } };
          if (p.dataType === 'node' && p.data?.nodeId) {
            const n = nodeById.get(p.data.nodeId);
            if (!n) return '';
            return (
              tooltipTitle(n.label || n.ip || n.id, nodeKindLabel(n)) +
              (n.ip ? tooltipRow(CHART_CYAN, 'IP', n.ip) : '') +
              (n.hostname ? tooltipRow(CHART_TEXT_2, '主机名', n.hostname) : '') +
              tooltipRow(nodeColor(n), '告警数', formatNumber(n.alert_count ?? 0)) +
              (typeof n.risk_score === 'number' ? tooltipRow(CHART_GOLD, '风险评分', String(n.risk_score)) : '') +
              (n.risk_level ? tooltipRow(CHART_GOLD, '风险等级', severityLabel(normalizeSeverity(n.risk_level))) : '')
            );
          }
          if (p.dataType === 'edge' && p.data?.edgeKey) {
            const e = edgeByKey.get(p.data.edgeKey);
            if (!e) return '';
            const s = nodeById.get(e.source);
            const t = nodeById.get(e.target);
            return (
              tooltipTitle(
                `${s?.ip || s?.label || e.source} → ${t?.ip || t?.label || e.target}`,
                e.app_protocol || e.protocol || undefined,
              ) +
              tooltipRow(CHART_CYAN, '流量', formatBytes(e.bytes)) +
              tooltipRow(CHART_CYAN_LIGHT, '会话数', formatNumber(e.flows)) +
              tooltipRow(CHART_TEXT_2, '数据包', formatNumber(e.packets)) +
              tooltipRow(e.alert_count > 0 ? CHART_CINNABAR : CHART_TEXT_2, '相关告警', formatNumber(e.alert_count))
            );
          }
          return '';
        },
      },
      series: [
        {
          type: 'graph',
          layout: 'none',
          roam: true,
          draggable: true,
          zoom: viewRef.current.zoom,
          center: viewRef.current.center ?? undefined,
          scaleLimit: { min: 0.5, max: 3.5 },
          edgeSymbol: ['none', 'arrow'],
          edgeSymbolSize: 5,
          focusNodeAdjacency: false,
          label: {
            show: false,
            position: 'right',
            distance: 5,
            color: CHART_TEXT_2,
            fontSize: 10,
            fontFamily: 'JetBrains Mono, Consolas, monospace',
            formatter: (p: unknown) => {
              const d = (p as { data?: { name?: string } }).data;
              return d?.name ?? '';
            },
          },
          emphasis: {
            focus: 'adjacency',
            scale: 1.25,
            label: { show: true, color: 'var(--tj-chart-label)' },
            lineStyle: { width: 2.5, color: CHART_CYAN_LIGHT, opacity: 1 },
          },
          blur: { itemStyle: { opacity: 0.25 }, lineStyle: { opacity: 0.08 } },
          data: nodeData,
          links: linkData,
        },
      ],
    } as TjChartOption;
  }, [positions, filtered.edges, labelNodeIds, selected, nodeById, edgeByKey, scopeKey, resetNonce]);

  const handleChartClick = useCallback((params: EChartClickParams) => {
    const d = params.data as { nodeId?: string; edgeKey?: string } | undefined;
    if (params.dataType === 'node' && d?.nodeId) {
      setSelected({ type: 'node', id: d.nodeId });
    } else if (params.dataType === 'edge' && d?.edgeKey) {
      setSelected({ type: 'edge', key: d.edgeKey });
    }
  }, []);

  const handleChartDblClick = useCallback(
    (params: EChartClickParams) => {
      const d = params.data as { nodeId?: string } | undefined;
      if (params.dataType !== 'node' || !d?.nodeId) return;
      const n = nodeById.get(d.nodeId);
      if (!n) return;
      const aid = assetIdFromNode(n);
      if (aid) navigate(`/assets/${aid}`);
      else if (n.ip) navigate(`/search?q=${encodeURIComponent(`ip:${n.ip}`)}`);
    },
    [nodeById, navigate],
  );

  // ---- 详细查看：缩放 / 平移 / 复位回调 ----
  const cancelPendingSync = useCallback(() => {
    if (syncRafRef.current != null) {
      cancelAnimationFrame(syncRafRef.current);
      syncRafRef.current = null;
    }
  }, []);

  useEffect(() => () => cancelPendingSync(), [cancelPendingSync]);

  // 读取图表实例上的真实 zoom/center（roam 的唯一事实源），写回 viewRef 供下一次 setOption 回填。
  const readChartView = useCallback((markDirty: boolean) => {
    const chart = chartRef.current;
    if (!chart) return;
    let zoom = 1;
    let center: number[] | null = null;
    try {
      const opt = chart.getOption() as { series?: Array<{ zoom?: number; center?: unknown }> } | undefined;
      const s = opt?.series?.[0];
      if (typeof s?.zoom === 'number' && Number.isFinite(s.zoom)) zoom = s.zoom;
      if (Array.isArray(s?.center) && s.center.length >= 2 && typeof s.center[0] === 'number' && typeof s.center[1] === 'number') {
        center = [s.center[0], s.center[1]];
      }
    } catch {
      return;
    }
    viewRef.current = { zoom, center };
    const percent = Math.max(1, Math.round(zoom * 100));
    setViewState((prev) => {
      const dirty = prev.dirty || markDirty;
      if (prev.percent === percent && prev.dirty === dirty) return prev;
      return { percent, dirty };
    });
  }, []);

  // graphroam 在滚轮/拖拽时高频触发：每帧最多同步一次 React 状态，避免无谓重渲染。
  const scheduleSync = useCallback(() => {
    if (syncRafRef.current != null) return;
    syncRafRef.current = requestAnimationFrame(() => {
      syncRafRef.current = null;
      readChartView(true);
    });
  }, [readChartView]);

  const handleGraphRoam = useCallback(() => {
    scheduleSync();
  }, [scheduleSync]);

  const handleChartReady = useCallback((chart: EChartInstance | null) => {
    chartRef.current = chart;
    if (!chart) return;
    // 新实例就绪：以实例当前值为准（复位/切换时间窗/网段过滤后即默认视角）。
    readChartView(false);
  }, [readChartView]);

  const zoomBy = useCallback((direction: 1 | -1) => {
    const chart = chartRef.current;
    if (!chart) return;
    const current = viewRef.current.zoom || 1;
    const raw = current * (direction > 0 ? 1.25 : 0.8);
    const target = Math.min(3.5, Math.max(0.5, raw));
    if (Math.abs(target - current) < 0.001) return;
    chart.dispatchAction({
      type: 'graphRoam',
      seriesIndex: 0,
      zoom: target / current,
      originX: chart.getWidth() / 2,
      originY: chart.getHeight() / 2,
    });
    scheduleSync();
  }, [scheduleSync]);

  const zoomIn = useCallback(() => zoomBy(1), [zoomBy]);
  const zoomOut = useCallback(() => zoomBy(-1), [zoomBy]);

  const panBy = useCallback((dx: number, dy: number) => {
    const chart = chartRef.current;
    if (!chart) return;
    // ECharts 约定：dx>0 表示相机左移（内容右移），与方向键“向左看”一致。
    chart.dispatchAction({ type: 'graphRoam', seriesIndex: 0, dx, dy });
    scheduleSync();
  }, [scheduleSync]);

  const resetView = useCallback(() => {
    cancelPendingSync();
    viewRef.current = { zoom: 1, center: null };
    setViewState({ percent: 100, dirty: false });
    // 递增 nonce → ScreenChart 以新 key 重建 ECharts 实例，彻底清除内部 roam 变换。
    setResetNonce((n) => n + 1);
  }, [cancelPendingSync]);

  // 切换实时窗口 / 探针开关 / 网段过滤时回到默认视角（旧视角属于旧数据范围）。
  useEffect(() => {
    cancelPendingSync();
    viewRef.current = { zoom: 1, center: null };
    setViewState({ percent: 100, dirty: false });
  }, [scopeKey, cancelPendingSync]);

  const handleViewportKeyDown = useCallback((e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const target = e.target as HTMLElement | null;
    if (target && (target.isContentEditable || target.closest('input,textarea,select,button,a'))) return;
    let handled = true;
    switch (e.key) {
      case '+':
      case '=':
        zoomBy(1);
        break;
      case '-':
      case '_':
        zoomBy(-1);
        break;
      case '0':
      case 'Home':
      case 'Escape':
        resetView();
        break;
      case 'ArrowLeft':
        panBy(48, 0);
        break;
      case 'ArrowRight':
        panBy(-48, 0);
        break;
      case 'ArrowUp':
        panBy(0, 48);
        break;
      case 'ArrowDown':
        panBy(0, -48);
        break;
      default:
        handled = false;
    }
    if (handled) e.preventDefault();
  }, [zoomBy, panBy, resetView]);

  const activeMotion = !reduced && !paused;
  const chartKey = scopeKey + '#' + String(resetNonce);

  const loading = topoQ.isLoading && !data;
  const error = topoQ.isError && !data ? (topoQ.error instanceof Error ? topoQ.error.message : '拓扑数据加载失败') : null;
  const degraded = Boolean(data?.degraded);
  const meta = data?.meta;

  // ---- 选中详情 ----
  const selectedNode = selected?.type === 'node' ? nodeById.get(selected.id) ?? null : null;
  const selectedEdge =
    selected?.type === 'edge' ? edgeByKey.get(selected.key) ?? null : null;

  const topEdges = useMemo(() => [...filtered.edges].sort((a, b) => b.bytes - a.bytes).slice(0, 6), [filtered.edges]);
  const riskNodes = useMemo(
    () =>
      [...filtered.nodes]
        .filter((n) => n.alert_count > 0 || (n.risk_score ?? 0) > 0)
        .sort((a, b) => b.alert_count - a.alert_count || (b.risk_score ?? 0) - (a.risk_score ?? 0))
        .slice(0, 6),
    [filtered.nodes],
  );

  const selectNode = (id: string) => setSelected({ type: 'node', id });
  const selectEdge = (e: TopologyEdge) => setSelected({ type: 'edge', key: edgeKey(e) });

  return (
    <div className="flex h-full min-h-0 flex-col gap-3" data-testid="topology-page">
      <ScreenHeader
        eyebrow="SCREEN · 02 / TOPOLOGY"
        title="网络拓扑"
        description="内外部访问关系图谱：连线粗细代表流量大小，红色节点与连线表示涉及告警；点击节点/连线下钻详情。"
      >
        <label className="relative flex h-8 items-center">
          <Search size={13} className="pointer-events-none absolute left-2.5 text-ink-4" aria-hidden />
          <input
            type="text"
            value={subnetInput}
            onChange={(e) => setSubnetInput(e.target.value)}
            placeholder="网段过滤 · 如 10.10. / 203.0.113"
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
        <ScreenFreshness
          updatedAt={topoQ.dataUpdatedAt || null}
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

      <div className="tj-screen-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12">
        {/* 图谱主面板 */}
        <ScreenPanel
          title="访问关系图"
          eyebrow="ACCESS GRAPH"
          subtitle={
            loading
              ? undefined
              : `${formatNumber(filtered.nodes.length)} 节点 · ${formatNumber(filtered.edges.length)} 条关系`
          }
          className="col-span-1 xl:col-span-9"
          bodyClassName="relative min-h-0 flex-1"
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
                  ? `没有 IP 或标签包含「${subnet}」的节点；清空过滤条件可查看完整拓扑。`
                  : '当前时间窗内没有可用的流量访问关系；切换时间窗或等待采集数据接入。'
              }
              action={
                subnet ? (
                  <Button variant="secondary" size="sm" icon={<RotateCcw size={12} aria-hidden />} onClick={() => setSubnetInput('')}>
                    清空过滤
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <div
              ref={chartWrapRef}
              role="group"
              tabIndex={0}
              aria-label="网络访问关系拓扑图：滚轮或双指缩放，拖拽平移，方向键平移，加减号缩放，0 复位。点击节点或关系在右侧查看详情。"
              data-testid="topology-viewport"
              data-zoom={viewState.percent}
              data-motion={activeMotion ? 'on' : 'off'}
              onKeyDown={handleViewportKeyDown}
              className="absolute inset-0 outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[color:var(--tj-cyan-500)]"
            >
              <ScreenChart
                key={chartKey}
                option={graphOption}
                height="100%"
                onClick={handleChartClick}
                onEvents={{
                  dblclick: handleChartDblClick as (params: unknown) => void,
                  graphroam: handleGraphRoam,
                }}
                onChartReady={handleChartReady}
                ariaLabel="网络访问关系拓扑图"
              />
              {activeMotion ? (
                <div
                  className="tj-scan-overlay pointer-events-none absolute inset-0 z-[1] overflow-hidden"
                  aria-hidden
                  data-testid="topology-motion"
                >
                  <span className="tj-scan-overlay__beam" />
                </div>
              ) : null}
              <ViewportControls
                className="absolute right-2 top-7 z-20"
                percent={viewState.percent}
                onZoomIn={zoomIn}
                onZoomOut={zoomOut}
                onReset={resetView}
                canZoomIn={viewState.percent < 350}
                canZoomOut={viewState.percent > 50}
                canReset={viewState.dirty || viewState.percent !== 100}
                testIdPrefix="topology-viewport"
                showResetLabel={false}
              />
              {/* 图例（覆盖在画布左下角，不拦截鼠标） */}
              <div className="pointer-events-none absolute bottom-2 left-3 flex flex-wrap items-center gap-x-4 gap-y-1 rounded-sm border border-line-1 bg-bg-1/80 px-2.5 py-1.5 font-mono text-[10px] text-ink-3">
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-full" style={{ background: CHART_CYAN }} aria-hidden /> 内部资产
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rotate-45" style={{ background: 'var(--tj-sev-info)' }} aria-hidden /> 外部节点
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-2 w-2 rounded-sm" style={{ background: CHART_GOLD }} aria-hidden /> 采集探针
                </span>
                <span className="inline-flex items-center gap-1.5">
                  <span className="h-[2px] w-5" style={{ background: CHART_CINNABAR }} aria-hidden /> 涉警关系
                </span>
                <span className="text-ink-4">粗细 = 流量 · 双击节点下钻 · 滚轮缩放 / 拖拽平移 · 点击选中查看右侧详情 · 0 复位</span>
              </div>
              <div className="pointer-events-none absolute right-3 top-1 font-mono text-[10px] tracking-[0.14em] text-ink-4">
                ROAM · ZOOM · CLICK TO INSPECT
              </div>
            </div>
          )}
        </ScreenPanel>

        {/* 右侧详情与统计 */}
        <div className="col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-3">
          {/* 选择详情 */}
          <ScreenPanel
            title={selectedNode ? '节点详情' : selectedEdge ? '关系详情' : '选择节点或关系'}
            eyebrow="INSPECTOR"
            tone={selectedNode || selectedEdge ? 'cyan' : 'cyan'}
            className="flex-[1.05]"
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
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<Search size={13} aria-hidden />}
                      onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${selectedNode.ip}`)}`)}
                      className="w-full"
                    >
                      检索该 IP 的全流量
                    </Button>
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
                    </dl>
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
                        <Button
                          variant="primary"
                          size="sm"
                          iconRight={<ArrowRight size={13} aria-hidden />}
                          onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${s?.ip || t?.ip || ''}`)}`)}
                          className="w-full"
                        >
                          下钻该会话全流量
                        </Button>
                      ) : null}
                    </div>
                  </div>
                );
              })()
            ) : (
              <ScreenEmpty
                icon={<Crosshair size={18} />}
                title="点击图中节点或连线"
                description="查看节点画像、风险评分与访问关系，并可下钻到资产档案或全流量检索。双击节点可直接进入。"
                className="min-h-[180px]"
              />
            )}
          </ScreenPanel>

          {/* 风险节点 */}
          <ScreenPanel
            title="风险节点"
            subtitle="按告警数"
            tone="danger"
            className="flex-1"
            bodyClassName="tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-2.5 pb-2"
            actions={<ScreenBadge tone="danger">{formatNumber(riskNodes.length)}</ScreenBadge>}
          >
            {loading ? (
              <ScreenSkeleton rows={4} />
            ) : riskNodes.length === 0 ? (
              <ScreenEmpty title="暂无涉警节点" icon={<ShieldAlert size={18} />} description="当前过滤范围内的节点没有关联告警。" className="min-h-[120px]" />
            ) : (
              <ul className="flex flex-col gap-1">
                {riskNodes.map((n) => (
                  <li key={n.id}>
                    <button
                      type="button"
                      onClick={() => selectNode(n.id)}
                      className={cn(
                        'flex w-full items-center gap-2 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                        selected?.type === 'node' && selected.id === n.id && 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)]',
                      )}
                    >
                      <span className="h-2 w-2 shrink-0 rotate-45 rounded-[1px]" style={{ background: nodeColor(n) }} aria-hidden />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-mono text-[12px] text-ink-1">{n.ip || n.label}</span>
                        <span className="block truncate text-[11px] text-ink-4">{n.hostname || nodeKindLabel(n)}</span>
                      </span>
                      <span className="tj-nums shrink-0 font-mono text-[11px] text-cinnabar-500">{n.alert_count}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </ScreenPanel>

          {/* 流量关系 Top */}
          <ScreenPanel
            title="流量关系 Top"
            subtitle="按字节数"
            tone="gold"
            className="flex-1"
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
                  const k = edgeKey(e);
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
                          {e.app_protocol ? <span className="text-cyan-400/80">{e.app_protocol}</span> : null}
                          <span>会话 {formatNumber(e.flows)}</span>
                          {e.alert_count > 0 ? <span className="text-cinnabar-500">涉警 {e.alert_count}</span> : null}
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
