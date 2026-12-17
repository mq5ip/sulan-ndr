import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
} from 'react';
import { AlertTriangle, Globe2, Radar, Server } from 'lucide-react';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber } from '@/lib/format';
import type { TopologyEdge, TopologyNode } from '@/types/screen';
import { ViewportControls } from '../components/ViewportControls';
import {
  CARD_HEIGHT,
  CARD_WIDTH,
  LANE_HEADER_HEIGHT,
  LANE_ORDER,
  LANE_SHORT_NAME,
  LANE_WIDTH,
  RELATION_ORDER,
  RELATION_META,
  computeTopologyLayout,
  edgeKeyOf,
  estimateLabelWidth,
  laneOfNode,
  nodeDisplayName,
  nodeKindLabel,
  nodeSecondaryText,
  type LayoutEdge,
  type LayoutNode,
  type TopologyLaneKey,
  type TopologySelection,
} from './topologyLayout';
import {
  INITIAL_TOPOLOGY_VIEW,
  TOPOLOGY_FALLBACK_VIEWPORT,
  TOPOLOGY_MAX_ZOOM,
  TOPOLOGY_MIN_ZOOM,
  TOPOLOGY_PAN_STEP,
  clampPanAtZoom,
  panTopologyBy,
  topologyOffsets,
  wheelZoomFactor,
  zoomTopologyAt,
  zoomTopologyByStep,
  type TopologyView,
  type TopologyViewTransform,
  type TopologyViewportDims,
} from './topologyView';
import { nodeCardDetail, nodeZoneTag } from './topologyInsights';
import './topology.css';

const LANE_ICONS: Record<TopologyLaneKey, typeof Globe2> = {
  external: Globe2,
  internal: Server,
  probe: Radar,
};

const DRAG_THRESHOLD_PX = 3;
const WHEEL_LINE_HEIGHT = 16;
const WHEEL_PAGE_HEIGHT = 400;
const HIT_STROKE_WIDTH = 16;
const NO_LANES: TopologyLaneKey[] = [];

interface GestureState {
  mode: 'idle' | 'pan' | 'pinch';
  moved: boolean;
  startX: number;
  startY: number;
  lastX: number;
  lastY: number;
  lastDistance: number;
  lastMidX: number;
  lastMidY: number;
}

function idleGesture(): GestureState {
  return { mode: 'idle', moved: false, startX: 0, startY: 0, lastX: 0, lastY: 0, lastDistance: 0, lastMidX: 0, lastMidY: 0 };
}

export interface TopologyGraphProps {
  nodes: readonly TopologyNode[];
  edges: readonly TopologyEdge[];
  selected: TopologySelection;
  onSelectNode: (id: string) => void;
  onSelectEdge: (edge: TopologyEdge) => void;
  onDrillNode: (node: TopologyNode) => void;
  /** realtime 且未暂停且未开启“减少动效”时为 true */
  activeMotion: boolean;
  /** 数据范围（时间窗/探针开关/网段过滤）；只有它变化才复位视角与折叠展开状态 */
  scopeKey: string;
}

function nodeAriaLabel(n: TopologyNode): string {
  const parts = [nodeKindLabel(n), nodeDisplayName(n)];
  const secondary = nodeSecondaryText(n);
  if (secondary) parts.push(secondary);
  if (n.alert_count > 0) parts.push(`告警 ${formatNumber(n.alert_count)}`);
  if (typeof n.risk_score === 'number' && n.risk_score > 0) parts.push(`风险评分 ${n.risk_score}`);
  return parts.join('，');
}

function edgeAriaLabel(le: LayoutEdge, layout: { nodeById: Map<string, LayoutNode> }): string {
  const source = layout.nodeById.get(le.source)?.node;
  const target = layout.nodeById.get(le.target)?.node;
  const from = source ? nodeDisplayName(source) : le.source;
  const to = target ? nodeDisplayName(target) : le.target;
  const app = le.edge.app_protocol ? `，${le.edge.app_protocol}` : '';
  const alert = le.edge.alert_count > 0 ? `涉警 ${formatNumber(le.edge.alert_count)}` : '无告警';
  return `访问关系 ${from} → ${to}，流量 ${formatBytes(le.edge.bytes)}${app}，${alert}。点击或按回车查看详情`;
}

function nodeTooltip(n: TopologyNode): string {
  const lines = [nodeDisplayName(n)];
  lines.push(`分区：${nodeZoneTag(n)} · ${nodeKindLabel(n)}`);
  if (n.ip) lines.push(`IP：${n.ip}`);
  if (n.hostname) lines.push(`主机名：${n.hostname}`);
  lines.push(`告警：${n.alert_count}`);
  if (typeof n.risk_score === 'number') lines.push(`风险评分：${n.risk_score}`);
  lines.push('单击查看详情 · 双击下钻');
  return lines.join('\n');
}

export function TopologyGraph({
  nodes,
  edges,
  selected,
  onSelectNode,
  onSelectEdge,
  onDrillNode,
  activeMotion,
  scopeKey,
}: TopologyGraphProps) {
  const idPrefix = useId().replace(/[^a-zA-Z0-9_-]/g, '');
  const stageRef = useRef<HTMLDivElement>(null);

  const [view, setView] = useState<TopologyView>(INITIAL_TOPOLOGY_VIEW);
  const [hover, setHover] = useState<TopologySelection>(null);
  const [dragging, setDragging] = useState(false);
  const [measured, setMeasured] = useState({ width: 0, height: 0 });
  // 展开的泳道与 scope 绑定：切换时间窗/探针/网段后自动回到默认折叠态；同 scope 实时刷新保留展开
  const [expandState, setExpandState] = useState<{ scope: string; lanes: TopologyLaneKey[] }>({
    scope: scopeKey,
    lanes: [],
  });
  const expandedLanes = useMemo(
    () => (expandState.scope === scopeKey ? expandState.lanes : NO_LANES),
    [expandState, scopeKey],
  );
  const layout = useMemo(
    () => computeTopologyLayout(nodes, edges, { expanded: expandedLanes }),
    [nodes, edges, expandedLanes],
  );

  const pointersRef = useRef(new Map<number, { x: number; y: number }>());
  const gestureRef = useRef<GestureState>(idleGesture());

  const viewportWidth = measured.width > 0 ? measured.width : TOPOLOGY_FALLBACK_VIEWPORT.width;
  const viewportHeight = measured.height > 0 ? measured.height : TOPOLOGY_FALLBACK_VIEWPORT.height;
  const dims = useMemo<TopologyViewportDims>(
    () => ({
      viewportWidth,
      viewportHeight,
      contentWidth: layout.width,
      contentHeight: layout.height,
      fitHeight: layout.fitHeight,
    }),
    [viewportWidth, viewportHeight, layout.width, layout.height, layout.fitHeight],
  );
  const dimsRef = useRef(dims);
  dimsRef.current = dims;

  // ---- 容器尺寸测量（容器缩放/响应式断点后重新适配） ----
  useLayoutEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const read = () => {
      const width = el.clientWidth;
      const height = el.clientHeight;
      setMeasured((prev) => (prev.width === width && prev.height === height ? prev : { width, height }));
    };
    read();
    let observer: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      observer = new ResizeObserver(read);
      observer.observe(el);
    }
    window.addEventListener('resize', read);
    return () => {
      observer?.disconnect();
      window.removeEventListener('resize', read);
    };
  }, []);

  // ---- scope 变化：复位视角/展开/手势，不清 hover 之外的东西 ----
  useEffect(() => {
    setView(INITIAL_TOPOLOGY_VIEW);
    setHover(null);
    setDragging(false);
    setExpandState({ scope: scopeKey, lanes: [] });
    pointersRef.current.clear();
    gestureRef.current = idleGesture();
  }, [scopeKey]);

  // ---- 选中项被折叠在默认上限之外时自动展开其所在栏（例如从右侧排行点选） ----
  useEffect(() => {
    if (!selected) return;
    const missing = new Set<TopologyLaneKey>();
    if (selected.type === 'node') {
      if (!layout.nodeById.has(selected.id)) {
        const n = nodes.find((x) => x.id === selected.id);
        if (n) missing.add(laneOfNode(n));
      }
    } else if (!layout.edges.some((e) => e.key === selected.key)) {
      const raw = edges.find((e) => edgeKeyOf(e) === selected.key);
      if (raw) {
        for (const id of [raw.source, raw.target]) {
          if (layout.nodeById.has(id)) continue;
          const n = nodes.find((x) => x.id === id);
          if (n) missing.add(laneOfNode(n));
        }
      }
    }
    if (missing.size === 0) return;
    setExpandState((prev) => {
      const current = prev.scope === scopeKey ? prev.lanes : [];
      const next = [...current];
      let changed = false;
      for (const lane of missing) {
        if (next.includes(lane)) continue;
        next.push(lane);
        changed = true;
      }
      return changed ? { scope: scopeKey, lanes: next } : prev;
    });
  }, [selected, layout, nodes, edges, scopeKey]);

  const expandLane = useCallback(
    (lane: TopologyLaneKey) => {
      setExpandState((prev) => {
        const current = prev.scope === scopeKey ? prev.lanes : [];
        if (current.includes(lane)) return prev;
        return { scope: scopeKey, lanes: [...current, lane] };
      });
    },
    [scopeKey],
  );

  const applyView = useCallback((updater: (prev: TopologyView) => TopologyViewTransform) => {
    setView((prev) => {
      const next = updater(prev);
      const clamped = clampPanAtZoom(next.panX, next.panY, next.zoom, dimsRef.current);
      if (clamped.zoom === prev.zoom && clamped.panX === prev.panX && clamped.panY === prev.panY) return prev;
      return { ...clamped, dirty: true };
    });
  }, []);

  const zoomIn = useCallback(() => {
    applyView((prev) => zoomTopologyByStep(prev, 1, dimsRef.current));
  }, [applyView]);
  const zoomOut = useCallback(() => {
    applyView((prev) => zoomTopologyByStep(prev, -1, dimsRef.current));
  }, [applyView]);
  const resetView = useCallback(() => {
    setView(INITIAL_TOPOLOGY_VIEW);
  }, []);

  // ---- 滚轮缩放（原生非 passive 监听，阻止页面滚动；以指针为锚） ----
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const onWheel = (event: WheelEvent) => {
      const target = event.target as Element | null;
      if (target && typeof target.closest === 'function' && target.closest('[data-zoom-pan-wheel-ignore]')) return;
      event.preventDefault();
      const unit = event.deltaMode === 1 ? WHEEL_LINE_HEIGHT : event.deltaMode === 2 ? WHEEL_PAGE_HEIGHT : 1;
      const factor = wheelZoomFactor(event.deltaY * unit);
      if (factor === 1) return;
      const rect = el.getBoundingClientRect();
      const focalX = event.clientX - rect.left;
      const focalY = event.clientY - rect.top;
      setView((prev) => {
        const next = zoomTopologyAt(prev, factor, focalX, focalY, dimsRef.current);
        if (next.zoom === prev.zoom && next.panX === prev.panX && next.panY === prev.panY) return prev;
        return { ...next, dirty: true };
      });
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  // ---- 指针拖拽平移 / 双指捏合（以两指中点为锚） ----
  const handlePointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.pointerType === 'mouse' && event.button !== 0) return;
    const target = event.target as Element | null;
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('button,a,input,textarea,select,[data-zoom-pan-ignore],[data-topology-interactive]')
    ) {
      return;
    }
    pointersRef.current.set(event.pointerId, { x: event.clientX, y: event.clientY });
    try {
      event.currentTarget.setPointerCapture?.(event.pointerId);
    } catch {
      /* 某些环境不支持 pointer capture，不影响拖拽 */
    }
    const points = [...pointersRef.current.values()];
    if (points.length === 1) {
      gestureRef.current = {
        ...idleGesture(),
        mode: 'pan',
        startX: event.clientX,
        startY: event.clientY,
        lastX: event.clientX,
        lastY: event.clientY,
      };
      setDragging(true);
    } else if (points.length >= 2) {
      const [a, b] = points;
      gestureRef.current = {
        ...gestureRef.current,
        mode: 'pinch',
        moved: true,
        lastDistance: Math.hypot(a.x - b.x, a.y - b.y) || 1,
        lastMidX: (a.x + b.x) / 2,
        lastMidY: (a.y + b.y) / 2,
      };
      setDragging(true);
    }
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const pointers = pointersRef.current;
    if (!pointers.has(event.pointerId)) return;
    pointers.set(event.pointerId, { x: event.clientX, y: event.clientY });
    const gesture = gestureRef.current;
    const points = [...pointers.values()];
    if (points.length >= 2) {
      const [a, b] = points;
      const distance = Math.hypot(a.x - b.x, a.y - b.y) || 1;
      const midX = (a.x + b.x) / 2;
      const midY = (a.y + b.y) / 2;
      if (gesture.mode === 'pinch') {
        const factor = distance / (gesture.lastDistance || 1);
        const dx = midX - gesture.lastMidX;
        const dy = midY - gesture.lastMidY;
        if (factor !== 1 || dx !== 0 || dy !== 0) {
          const rect = event.currentTarget.getBoundingClientRect();
          setView((prev) => {
            let next = factor !== 1 ? zoomTopologyAt(prev, factor, midX - rect.left, midY - rect.top, dimsRef.current) : prev;
            if (dx !== 0 || dy !== 0) next = panTopologyBy(next, dx, dy, dimsRef.current);
            const zoom = Math.min(TOPOLOGY_MAX_ZOOM, Math.max(TOPOLOGY_MIN_ZOOM, next.zoom));
            const clamped = clampPanAtZoom(next.panX, next.panY, zoom, dimsRef.current);
            if (clamped.zoom === prev.zoom && clamped.panX === prev.panX && clamped.panY === prev.panY) return prev;
            return { ...clamped, dirty: true };
          });
        }
        gesture.lastDistance = distance;
        gesture.lastMidX = midX;
        gesture.lastMidY = midY;
      }
    } else if (gesture.mode === 'pan') {
      const dx = event.clientX - gesture.lastX;
      const dy = event.clientY - gesture.lastY;
      if (!gesture.moved) {
        const travelX = event.clientX - gesture.startX;
        const travelY = event.clientY - gesture.startY;
        if (Math.hypot(travelX, travelY) >= DRAG_THRESHOLD_PX) gesture.moved = true;
      }
      if (gesture.moved && (dx !== 0 || dy !== 0)) {
        applyView((prev) => panTopologyBy(prev, dx, dy, dimsRef.current));
      }
      gesture.lastX = event.clientX;
      gesture.lastY = event.clientY;
    }
  };

  const endPointer = (event: ReactPointerEvent<HTMLDivElement>) => {
    const pointers = pointersRef.current;
    if (!pointers.has(event.pointerId)) return;
    pointers.delete(event.pointerId);
    try {
      event.currentTarget.releasePointerCapture?.(event.pointerId);
    } catch {
      /* ignore */
    }
    const remaining = [...pointers.values()];
    if (remaining.length === 1) {
      gestureRef.current = {
        ...gestureRef.current,
        mode: 'pan',
        moved: true,
        startX: remaining[0].x,
        startY: remaining[0].y,
        lastX: remaining[0].x,
        lastY: remaining[0].y,
        lastDistance: 0,
      };
    } else if (remaining.length === 0) {
      gestureRef.current = idleGesture();
      setDragging(false);
    }
  };

  useEffect(() => {
    const onVisibility = () => {
      if (document.visibilityState !== 'hidden') return;
      pointersRef.current.clear();
      gestureRef.current = idleGesture();
      setDragging(false);
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => document.removeEventListener('visibilitychange', onVisibility);
  }, []);

  // ---- 键盘：+/- 缩放、方向键平移、0/Home/Escape 复位 ----
  const handleKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    const target = event.target as Element | null;
    if (target && (target as HTMLElement).isContentEditable) return;
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('input,textarea,select,button,a,[role="button"]')
    ) {
      return;
    }
    let handled = true;
    switch (event.key) {
      case '+':
      case '=':
        applyView((prev) => zoomTopologyByStep(prev, 1, dimsRef.current));
        break;
      case '-':
      case '_':
        applyView((prev) => zoomTopologyByStep(prev, -1, dimsRef.current));
        break;
      case '0':
      case 'Home':
      case 'Escape':
        resetView();
        break;
      case 'ArrowLeft':
        applyView((prev) => panTopologyBy(prev, TOPOLOGY_PAN_STEP, 0, dimsRef.current));
        break;
      case 'ArrowRight':
        applyView((prev) => panTopologyBy(prev, -TOPOLOGY_PAN_STEP, 0, dimsRef.current));
        break;
      case 'ArrowUp':
        applyView((prev) => panTopologyBy(prev, 0, TOPOLOGY_PAN_STEP, dimsRef.current));
        break;
      case 'ArrowDown':
        applyView((prev) => panTopologyBy(prev, 0, -TOPOLOGY_PAN_STEP, dimsRef.current));
        break;
      default:
        handled = false;
    }
    if (handled) event.preventDefault();
  };

  // ---- 焦点（选中优先，其次 hover）：高亮关联节点/边，其余淡出 ----
  const focus: TopologySelection = selected ?? hover;
  const activeNodeIds = new Set<string>();
  const activeEdgeKeys = new Set<string>();
  if (focus) {
    if (focus.type === 'node') {
      activeNodeIds.add(focus.id);
      for (const le of layout.edges) {
        if (le.source === focus.id || le.target === focus.id) {
          activeEdgeKeys.add(le.key);
          activeNodeIds.add(le.source);
          activeNodeIds.add(le.target);
        }
      }
    } else {
      activeEdgeKeys.add(focus.key);
      for (const le of layout.edges) {
        if (le.key === focus.key) {
          activeNodeIds.add(le.source);
          activeNodeIds.add(le.target);
        }
      }
    }
  }

  const orderedEdges = useMemo(() => {
    const rank = (le: LayoutEdge) =>
      selected?.type === 'edge' && selected.key === le.key ? 2 : le.risky ? 1 : 0;
    return [...layout.edges].sort((a, b) => rank(a) - rank(b) || a.strokeWidth - b.strokeWidth);
  }, [layout.edges, selected]);

  const selectedEdgeLayout =
    selected?.type === 'edge' ? layout.edges.find((le) => le.key === selected.key) ?? null : null;

  const { scale, offsetX, offsetY } = topologyOffsets(view, dims);
  const canvasStyle: CSSProperties = {
    width: layout.width,
    height: layout.height,
    transform: `translate3d(${offsetX}px, ${offsetY}px, 0) scale(${scale})`,
  };
  const percent = Math.round(view.zoom * 100);
  const canZoomIn = view.zoom < TOPOLOGY_MAX_ZOOM - 0.001;
  const canZoomOut = view.zoom > TOPOLOGY_MIN_ZOOM + 0.001;
  const canReset = view.dirty || view.zoom !== 1 || view.panX !== 0 || view.panY !== 0;

  const arrowId = (variant: 'normal' | 'risky' | 'selected' | 'dim', relation: LayoutEdge['relation']) =>
    `${idPrefix}-arrow-${variant}-${relation}`;

  let edgeChip: ReactNode = null;
  if (selectedEdgeLayout) {
    const e = selectedEdgeLayout.edge;
    const text =
      e.alert_count > 0
        ? `${formatBytes(e.bytes)} · 告警 ${formatNumber(e.alert_count)}`
        : formatBytes(e.bytes);
    const width = estimateLabelWidth(text, 10) + 18;
    const cx = Math.min(layout.width - width / 2 - 4, Math.max(width / 2 + 4, selectedEdgeLayout.midX));
    const x = cx - width / 2;
    const y = selectedEdgeLayout.midY - 10;
    edgeChip = (
      <g className="tj-topology-edge-label" aria-hidden="true" data-testid="topology-edge-label">
        <rect x={x} y={y} width={width} height={20} rx={4} />
        <text x={cx} y={y + 13.5} textAnchor="middle">
          {text}
        </text>
      </g>
    );
  }

  const truncateTip = (value: string, max = 12) =>
    value.length > max ? `${value.slice(0, max - 1)}…` : value;
  const edgeHints: ReactNode[] = [];
  // 可读性：选中节点的关联关系在右侧清单完整列出，图面仅在“悬停节点且未选中同一节点”时
  // 展示前 6 条关系提示，避免选中状态下连线标签与节点卡片互相遮挡。
  const hintNodeId =
    hover?.type === 'node' && !(selected?.type === 'node' && selected.id === hover.id) ? hover.id : null;
  if (hintNodeId) {
    const connected = layout.edges
      .filter((le) => le.source === hintNodeId || le.target === hintNodeId)
      .sort(
        (a, b) =>
          (b.risky ? 1 : 0) - (a.risky ? 1 : 0) ||
          (b.edge.bytes ?? 0) - (a.edge.bytes ?? 0) ||
          a.key.localeCompare(b.key),
      )
      .slice(0, 6);
    for (const le of connected) {
      const outgoing = le.source === hintNodeId;
      const otherId = outgoing ? le.target : le.source;
      const other = layout.nodeById.get(otherId);
      const name = truncateTip(other ? nodeDisplayName(other.node) : otherId);
      const text = `${outgoing ? '→' : '←'} ${name} ${formatBytes(le.edge.bytes)}`;
      const width = estimateLabelWidth(text, 9.5) + 16;
      const cx = Math.min(layout.width - width / 2 - 4, Math.max(width / 2 + 4, le.midX));
      const x = cx - width / 2;
      const y = le.midY - 9;
      edgeHints.push(
        <g
          key={le.key}
          className={cn(
            'tj-topology-edge-label',
            'tj-topology-edge-label--hint',
            le.risky && 'is-risky',
          )}
          data-testid={`topology-edge-hint-${le.key}`}
          aria-hidden="true"
        >
          <rect x={x} y={y} width={width} height={18} rx={9} />
          <text x={cx} y={y + 12.5} textAnchor="middle">
            {text}
          </text>
        </g>,
      );
    }
  }

  return (
    <div
      role="group"
      tabIndex={0}
      aria-label="网络访问关系拓扑图：自左向右为外部端点、内部资产、采集探针三层，连线由源指向目的。滚轮或双指缩放，拖拽平移，方向键平移，加减号缩放，0 复位。点击节点或连线在右侧查看详情，双击节点下钻。"
      data-testid="topology-viewport"
      data-zoom={percent}
      data-motion={activeMotion ? 'on' : 'off'}
      className="tj-topology-viewport absolute inset-0 outline-none"
      onKeyDown={handleKeyDown}
    >
      <div
        ref={stageRef}
        className={cn('tj-topology-stage', dragging && 'is-dragging')}
        data-testid="topology-stage"
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={endPointer}
        onPointerCancel={endPointer}
        onPointerLeave={() => setHover(null)}
      >
        <div className="tj-topology-canvas" data-testid="topology-canvas" style={canvasStyle}>
          <svg
            className="tj-topology-svg"
            width={layout.width}
            height={layout.height}
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            role="group"
            aria-label="访问关系连线（源 → 目的）"
          >
            <defs>
              <pattern id={`${idPrefix}-grid`} width="24" height="24" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="0.9" className="tj-topology-grid-dot" />
              </pattern>
              {layout.lanes.map((lane) => (
                <clipPath key={`clip-${lane.key}`} id={`${idPrefix}-clip-${lane.key}`}>
                  <rect x={lane.x + 1} y={lane.y + 1} width={lane.width - 2} height={lane.height - 2} rx={14} />
                </clipPath>
              ))}
              {RELATION_ORDER.flatMap((relation) =>
                (['normal', 'risky', 'selected', 'dim'] as const).map((variant) => (
                  <marker
                    key={`${variant}-${relation}`}
                    id={arrowId(variant, relation)}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="8"
                    markerHeight="8"
                    markerUnits="userSpaceOnUse"
                    orient="auto"
                  >
                    <path
                      d="M 0 0 L 10 5 L 0 10 Z"
                      fill={
                        variant === 'risky'
                          ? 'var(--topo-edge-risky)'
                          : variant === 'selected'
                            ? 'var(--topo-edge-selected)'
                            : variant === 'dim'
                              ? 'var(--topo-edge-dim)'
                              : RELATION_META[relation].accent
                      }
                    />
                  </marker>
                )),
              )}
            </defs>

            <rect
              className="tj-topology-grid"
              x={0}
              y={0}
              width={layout.width}
              height={layout.height}
              fill={`url(#${idPrefix}-grid)`}
              aria-hidden="true"
            />

            <g className="tj-topology-lanes" aria-hidden="true">
              {layout.lanes.map((lane) => {
                const cx = lane.x + lane.width - 6;
                const cy = lane.y + lane.height - 6;
                return (
                  <g
                    key={lane.key}
                    className={`tj-topology-lane tj-topology-lane--${lane.key}`}
                    data-lane={lane.key}
                    data-testid={`topology-lane-${lane.key}`}
                  >
                    <rect
                      className="tj-topology-lane-halo"
                      x={lane.x - 4}
                      y={lane.y - 4}
                      width={lane.width + 8}
                      height={lane.height + 8}
                      rx={18}
                    />
                    <rect
                      className="tj-topology-lane-bg"
                      x={lane.x}
                      y={lane.y}
                      width={lane.width}
                      height={lane.height}
                      rx={14}
                    />
                    <g
                      className={`tj-topology-zone-deco tj-topology-zone-deco--${lane.key}`}
                      clipPath={`url(#${idPrefix}-clip-${lane.key})`}
                      aria-hidden="true"
                    >
                      {lane.key === 'external' ? (
                        <>
                          <circle cx={cx} cy={lane.y + 150} r={96} />
                          <circle cx={cx} cy={lane.y + 150} r={66} />
                          <ellipse cx={cx} cy={lane.y + 150} rx={30} ry={96} />
                          <line x1={cx - 96} y1={lane.y + 150} x2={cx} y2={lane.y + 150} />
                        </>
                      ) : lane.key === 'internal' ? (
                        <>
                          {Array.from({ length: 8 }).map((_, i) => (
                            <line
                              key={`h-${i}`}
                              x1={lane.x}
                              x2={lane.x + lane.width}
                              y1={lane.y + 112 + i * 38}
                              y2={lane.y + 112 + i * 38}
                            />
                          ))}
                          {Array.from({ length: 5 }).map((_, i) => (
                            <line
                              key={`v-${i}`}
                              x1={lane.x + 24 + i * 61}
                              x2={lane.x + 24 + i * 61}
                              y1={lane.y + 88}
                              y2={lane.y + lane.height}
                            />
                          ))}
                        </>
                      ) : (
                        <>
                          <circle cx={cx} cy={cy} r={186} />
                          <circle cx={cx} cy={cy} r={142} />
                          <circle cx={cx} cy={cy} r={98} />
                          <circle cx={cx} cy={cy} r={54} />
                          <g
                            className="tj-topology-radar-sweep"
                            style={{ transformOrigin: `${cx}px ${cy}px` }}
                          >
                            <path
                              d={`M ${cx} ${cy} L ${cx - 186} ${cy} A 186 186 0 0 1 ${cx - 131.5} ${cy - 131.5} Z`}
                            />
                          </g>
                        </>
                      )}
                    </g>
                    <g className="tj-topology-lane-corners" aria-hidden="true">
                      <path d={`M ${lane.x} ${lane.y + 18} V ${lane.y + 6} Q ${lane.x} ${lane.y} ${lane.x + 6} ${lane.y} H ${lane.x + 18}`} />
                      <path d={`M ${lane.x + lane.width - 18} ${lane.y} H ${lane.x + lane.width - 6} Q ${lane.x + lane.width} ${lane.y} ${lane.x + lane.width} ${lane.y + 6} V ${lane.y + 18}`} />
                      <path d={`M ${lane.x} ${lane.y + lane.height - 18} V ${lane.y + lane.height - 6} Q ${lane.x} ${lane.y + lane.height} ${lane.x + 6} ${lane.y + lane.height} H ${lane.x + 18}`} />
                      <path d={`M ${lane.x + lane.width - 18} ${lane.y + lane.height} H ${lane.x + lane.width - 6} Q ${lane.x + lane.width} ${lane.y + lane.height} ${lane.x + lane.width} ${lane.y + lane.height - 6} V ${lane.y + lane.height - 18}`} />
                    </g>
                    <g
                      transform={`translate(${lane.x + 31} ${lane.y + 31})`}
                      className="tj-topology-lane-icon"
                      aria-hidden="true"
                    >
                      <circle r={13} className="tj-topology-lane-icon-bg" />
                      {lane.key === 'external' ? (
                        <g className="tj-topology-lane-glyph">
                          <circle r="6.2" />
                          <ellipse rx="2.9" ry="6.2" />
                          <path d="M -6.2 0 H 6.2" />
                        </g>
                      ) : lane.key === 'internal' ? (
                        <g className="tj-topology-lane-glyph">
                          <rect x="-5.5" y="-5.5" width="11" height="11" rx="2" />
                          <path d="M -5.5 0 H 5.5 M 0 -5.5 V 5.5" />
                        </g>
                      ) : (
                        <g className="tj-topology-lane-glyph">
                          <circle r="6.4" />
                          <circle r="2.4" />
                          <path d="M 0 -6.4 V -9.2 M 0 6.4 V 9.2 M -6.4 0 H -9.2 M 6.4 0 H 9.2" />
                        </g>
                      )}
                    </g>
                    <rect className="tj-topology-lane-bar" x={lane.x + 16} y={lane.y} width={46} height={3} rx={1.5} />
                    <text className="tj-topology-lane-title" x={lane.x + 54} y={lane.y + 28}>
                      {lane.title}
                    </text>
                    <text className="tj-topology-lane-sub" x={lane.x + 54} y={lane.y + 45}>
                      {lane.zoneCode} · {lane.subtitle}
                    </text>
                    <line
                      className="tj-topology-lane-divider"
                      x1={lane.x + 16}
                      x2={lane.x + lane.width - 16}
                      y1={lane.y + 78}
                      y2={lane.y + 78}
                    />
                    <text className="tj-topology-lane-stats" x={lane.x + 16} y={lane.y + 68}>
                      {lane.nodes.length}/{lane.totalCount} 节点 · {lane.relationCount} 关系 · {formatBytes(lane.totalBytes)}
                    </text>
                    {lane.alertNodeCount > 0 || lane.alertEdgeCount > 0 ? (
                      <g className="tj-topology-lane-alert" transform={`translate(${lane.x + lane.width - 82} ${lane.y + 17})`}>
                        <rect width="68" height="18" rx="9" />
                        <circle cx="11" cy="9" r="2.6" />
                        <text x="18" y="12.5">
                          涉警 {lane.alertNodeCount + lane.alertEdgeCount}
                        </text>
                      </g>
                    ) : null}
                    {lane.nodes.length === 0 ? (
                      <text
                        className="tj-topology-lane-empty"
                        x={lane.x + lane.width / 2}
                        y={lane.y + lane.height / 2 + 10}
                        textAnchor="middle"
                      >
                        {lane.emptyText}
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </g>

            <g className="tj-topology-channels" aria-hidden="true">
              {layout.channels.map((channel) => {
                const lane = layout.lanes.find((l) => l.key === channel.fromLane);
                if (!lane) return null;
                const cx = channel.x + channel.width / 2;
                return (
                  <g
                    key={channel.key}
                    className="tj-topology-channel"
                    data-testid={`topology-channel-${channel.key}`}
                  >
                    <line
                      className="tj-topology-channel-rail"
                      x1={cx}
                      y1={lane.y + LANE_HEADER_HEIGHT - 4}
                      x2={cx}
                      y2={lane.y + lane.height - 12}
                    />
                    {channel.flows.slice(0, 4).map((flow, i) => {
                      const label = `${LANE_SHORT_NAME[flow.from]}→${LANE_SHORT_NAME[flow.to]} ${flow.count}`;
                      const pillWidth = estimateLabelWidth(label, 10) + 18;
                      return (
                        <g
                          key={`${flow.from}-${flow.to}`}
                          className={cn('tj-topology-channel-pill', flow.alerts > 0 && 'is-alert')}
                          transform={`translate(${cx - pillWidth / 2} ${lane.y + 30 + i * 26})`}
                        >
                          <rect width={pillWidth} height="20" rx="10" />
                          <text x={pillWidth / 2} y="13.5" textAnchor="middle">
                            {label}
                          </text>
                        </g>
                      );
                    })}
                    {channel.flows.length === 0 ? (
                      <text className="tj-topology-channel-empty" x={cx} y={lane.y + 52} textAnchor="middle">
                        无跨区访问
                      </text>
                    ) : null}
                  </g>
                );
              })}
            </g>

            <g className="tj-topology-edges">
              {orderedEdges.map((le) => {
                const edgeSelected = selected?.type === 'edge' && selected.key === le.key;
                const edgeActive = activeEdgeKeys.has(le.key);
                const edgeDim = focus !== null && !edgeActive;
                const arrowVariant = edgeSelected ? 'selected' : edgeDim ? 'dim' : le.risky ? 'risky' : 'normal';
                const label = edgeAriaLabel(le, layout);
                return (
                  <g
                    key={le.key}
                    className={cn(
                      'tj-topology-edge',
                      le.risky && 'is-risky',
                      edgeSelected && 'is-selected',
                      edgeActive && 'is-active',
                      edgeDim && 'is-dim',
                    )}
                    data-edge-key={le.key}
                    data-relation={le.relation}
                    data-risky={le.risky ? 'true' : 'false'}
                  >
                    {le.risky ? (
                      <path
                        className="tj-topology-edge-glow"
                        d={le.d}
                        strokeWidth={le.strokeWidth + 6}
                        aria-hidden="true"
                      />
                    ) : null}
                    <path
                      className={cn(
                        'tj-topology-edge-line',
                        `tj-topology-edge-line--${le.relation}`,
                        le.risky && 'is-risky',
                        edgeSelected && 'is-selected',
                      )}
                      d={le.d}
                      strokeWidth={le.strokeWidth}
                      markerEnd={`url(#${arrowId(arrowVariant, le.relation)})`}
                      aria-hidden="true"
                    />
                    {le.risky || edgeActive || edgeSelected ? (
                      <circle
                        className={cn(
                          'tj-topology-edge-origin',
                          `tj-topology-edge-origin--${le.relation}`,
                          le.risky && 'is-risky',
                        )}
                        cx={le.sourceX}
                        cy={le.sourceY}
                        r={le.risky ? 3 : 2.2}
                        aria-hidden="true"
                      />
                    ) : null}
                    {activeMotion && (le.risky || edgeSelected) ? (
                      <path
                        className="tj-topology-edge-flow"
                        d={le.d}
                        strokeWidth={Math.max(1.2, Math.min(2.4, le.strokeWidth * 0.65))}
                        aria-hidden="true"
                      />
                    ) : activeMotion ? (
                      <path
                        className={cn('tj-topology-edge-stream', `tj-topology-edge-stream--${le.relation}`)}
                        d={le.d}
                        strokeWidth={Math.max(1, Math.min(1.8, le.strokeWidth * 0.5))}
                        aria-hidden="true"
                      />
                    ) : null}
                    <path
                      className="tj-topology-edge-hit"
                      d={le.d}
                      role="button"
                      tabIndex={0}
                      aria-pressed={edgeSelected}
                      aria-label={label}
                      data-topology-interactive="edge"
                      data-edge-hit={le.key}
                      strokeWidth={HIT_STROKE_WIDTH}
                      onClick={(event) => {
                        event.stopPropagation();
                        onSelectEdge(le.edge);
                      }}
                      onKeyDown={(event) => {
                        if (event.key !== 'Enter' && event.key !== ' ') return;
                        event.preventDefault();
                        event.stopPropagation();
                        onSelectEdge(le.edge);
                      }}
                      onPointerEnter={(event) => {
                        if (event.pointerType === 'touch') return;
                        setHover({ type: 'edge', key: le.key });
                      }}
                      onPointerLeave={() =>
                        setHover((prev) => (prev?.type === 'edge' && prev.key === le.key ? null : prev))
                      }
                    >
                      <title>{label}</title>
                    </path>
                  </g>
                );
              })}
            </g>

            {edgeChip}
            {edgeHints}
          </svg>

          {layout.lanes
            .filter((lane) => lane.hiddenCount > 0)
            .map((lane) => (
              <button
                key={`expand-${lane.key}`}
                type="button"
                className="tj-topology-expand"
                data-testid={`topology-expand-${lane.key}`}
                data-topology-interactive="expand"
                aria-label={`展开${lane.title}其余 ${lane.hiddenCount} 个节点`}
                title={`默认仅显示前 ${lane.nodes.length} 个（按告警与风险优先）；展开该栏全部 ${lane.totalCount} 个节点`}
                style={
                  {
                    left: lane.x + 14,
                    top: lane.y + lane.height - 8 - 22,
                    width: LANE_WIDTH - 28,
                    '--lane-accent': lane.accent,
                  } as CSSProperties
                }
                onPointerDown={(event) => event.stopPropagation()}
                onClick={(event) => {
                  event.stopPropagation();
                  expandLane(lane.key);
                }}
              >
                <span aria-hidden="true">▾</span> 展开其余 {lane.hiddenCount} 个节点
              </button>
            ))}

          {layout.nodes.map((ln) => {
            const n = ln.node;
            const Icon = LANE_ICONS[ln.lane];
            const nodeSelected = selected?.type === 'node' && selected.id === n.id;
            const nodeActive = activeNodeIds.has(n.id);
            const nodeDim = focus !== null && !nodeActive;
            const showAlert = n.alert_count > 0;
            const showScore = !showAlert && typeof n.risk_score === 'number' && n.risk_score > 0;
            return (
              <button
                key={n.id}
                type="button"
                className={cn(
                  'tj-topology-node',
                  `tj-topology-node--${ln.lane}`,
                  ln.severity !== null && 'has-risk',
                  nodeSelected && 'is-selected',
                  nodeActive && 'is-active',
                  nodeDim && 'is-dim',
                )}
                data-testid={`topology-node-${n.id}`}
                data-node-id={n.id}
                data-lane={ln.lane}
                data-risk={ln.severity ?? undefined}
                aria-pressed={nodeSelected}
                aria-label={nodeAriaLabel(n)}
                title={nodeTooltip(n)}
                style={
                  {
                    left: ln.x,
                    top: ln.y,
                    width: CARD_WIDTH,
                    height: CARD_HEIGHT,
                    '--topo-accent': ln.accent,
                  } as CSSProperties
                }
                onPointerEnter={(event) => {
                  if (event.pointerType === 'touch') return;
                  setHover({ type: 'node', id: n.id });
                }}
                onPointerLeave={() =>
                  setHover((prev) => (prev?.type === 'node' && prev.id === n.id ? null : prev))
                }
                onClick={(event) => {
                  event.stopPropagation();
                  onSelectNode(n.id);
                }}
                onDoubleClick={(event) => {
                  event.stopPropagation();
                  onDrillNode(n);
                }}
                onKeyDown={(event) => {
                  if (event.key !== 'Enter' && event.key !== ' ') return;
                  event.stopPropagation();
                }}
              >
                <span className="tj-topology-node-icon" aria-hidden="true">
                  <Icon size={15} strokeWidth={1.8} />
                </span>
                <span className="tj-topology-node-body">
                  <span className="tj-topology-node-title">{nodeDisplayName(n)}</span>
                  <span className="tj-topology-node-meta">
                    <span className="tj-topology-node-zone">{nodeZoneTag(n)}</span>
                    {nodeCardDetail(n) ? (
                      <span className="tj-topology-node-sub" title={nodeCardDetail(n)}>
                        {nodeCardDetail(n)}
                      </span>
                    ) : null}
                  </span>
                </span>
                {showAlert ? (
                  <span className="tj-topology-node-badge" aria-hidden="true">
                    <AlertTriangle size={10} />
                    {formatNumber(n.alert_count)}
                  </span>
                ) : showScore ? (
                  <span className="tj-topology-node-score" aria-hidden="true">
                    风险 {n.risk_score}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>
      </div>

      {activeMotion ? (
        <div
          className="tj-topology-motion pointer-events-none absolute inset-0 z-[1] overflow-hidden"
          aria-hidden="true"
          data-testid="topology-motion"
        >
          <span className="tj-topology-motion__beam" />
        </div>
      ) : null}

      <ViewportControls
        className="absolute right-2 top-2 z-20"
        percent={percent}
        onZoomIn={zoomIn}
        onZoomOut={zoomOut}
        onReset={resetView}
        canZoomIn={canZoomIn}
        canZoomOut={canZoomOut}
        canReset={canReset}
        testIdPrefix="topology-viewport"
        showResetLabel={false}
      />
    </div>
  );
}
