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
} from 'react';
import { AlertTriangle, Globe2, Radar, Server } from 'lucide-react';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber } from '@/lib/format';
import type { TopologyEdge, TopologyNode } from '@/types/screen';
import { ViewportControls } from '../components/ViewportControls';
import {
  LANE_META,
  LANE_ORDER,
  computeTopologyLayout,
  edgeKeyOf,
  estimateLabelWidth,
  isAssetNode,
  laneOfNode,
  nodeDisplayName,
  nodeKindLabel,
  nodeSecondaryText,
  nodeSeverity,
  type LayoutEdge,
  type LayoutNode,
  type TopologyLaneKey,
  type TopologySelection,
} from './topologyLayout';
import { nodeZoneTag } from './topologyInsights';
import { wheelZoomFactor } from './topologyView';
import {
  INITIAL_TOPOLOGY_CAMERA,
  TOPOLOGY_FALLBACK_DIMS,
  TOPOLOGY_MAX_ZOOM,
  TOPOLOGY_MIN_ZOOM,
  cameraTransform,
  isCameraDirty,
  orbitCamera,
  orbitRingPoints,
  panCamera,
  projectTopologyPoint,
  quadraticCurveFor,
  resetCamera,
  sceneLabelPointForLane,
  scenePointForLane,
  zoomCamera,
  zoomCameraByStep,
  type ProjectedPoint,
  type TopologyCamera,
} from './topology3d';
import './topology.css';

const LANE_ICONS: Record<TopologyLaneKey, typeof Globe2> = {
  external: Globe2,
  internal: Server,
  probe: Radar,
};
const DRAG_THRESHOLD_PX = 3;
const HIT_STROKE_WIDTH = 16;
const ARROW_INSET_PX = 24;
const NO_LANES: TopologyLaneKey[] = [];
const ORBIT_LAYERS = [
  { radius: 330, z: -122, className: 'tj-topology-3d-orbit--external' },
  { radius: 150, z: -28, className: 'tj-topology-3d-orbit--internal' },
  { radius: 236, z: 138, className: 'tj-topology-3d-orbit--probe' },
] as const;

interface GestureState {
  mode: 'rotate' | 'pan';
  pointerId?: number;
  startX: number;
  startY: number;
  lastX: number;
  lastY: number;
  moved: boolean;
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

function clampToViewport(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function pointerIdOf(event: { pointerId?: number }): number | undefined {
  return typeof event.pointerId === 'number' ? event.pointerId : undefined;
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
  const [camera, setCamera] = useState<TopologyCamera>(() => ({ ...INITIAL_TOPOLOGY_CAMERA }));
  const [wheelMode, setWheelMode] = useState<'scroll' | 'zoom'>('scroll');
  const [hover, setHover] = useState<TopologySelection>(null);
  const [dragging, setDragging] = useState<'rotate' | 'pan' | null>(null);
  const [measured, setMeasured] = useState({ width: 0, height: 0 });
  // 3D 自动环绕：空闲 3 秒后缓慢环绕，交互/选中/暂停/减少动效时停止。
  const [autoOrbit, setAutoOrbit] = useState(true);
  const idleUntilRef = useRef<number>(Date.now() + 3000);
  const touchIdle = useCallback((ms = 5000) => {
    idleUntilRef.current = Date.now() + ms;
  }, []);
  const gestureRef = useRef<GestureState | null>(null);
  const wheelModeRef = useRef(wheelMode);
  wheelModeRef.current = wheelMode;

  // 展开的轨道层与 scope 绑定：同 scope 实时刷新保留，切换范围后回到默认折叠态。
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

  useLayoutEffect(() => {
    const el = stageRef.current;
    if (!el) return undefined;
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

  // 仅 scope 变化才复位相机；realtime 数据刷新保留旋转 / 俯仰 / 缩放 / 平移与展开状态。
  useEffect(() => {
    setCamera(resetCamera());
    setWheelMode('scroll');
    setHover(null);
    setDragging(null);
    gestureRef.current = null;
    idleUntilRef.current = Date.now() + 3000;
    setExpandState({ scope: scopeKey, lanes: [] });
  }, [scopeKey]);

  useEffect(() => {
    if (!activeMotion || !autoOrbit) return undefined;
    const timer = window.setInterval(() => {
      if (dragging || gestureRef.current) return;
      if (selected?.type === 'edge') return;
      if (Date.now() < idleUntilRef.current) return;
      setCamera((prev) => orbitCamera(prev, 0.22, 0));
    }, 50);
    return () => window.clearInterval(timer);
  }, [activeMotion, autoOrbit, dragging, selected]);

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

  // 滚轮默认不拦截：把纵向滚动还给页面/网格；Ctrl/⌘+滚轮或显式开启“滚轮缩放”才阻止默认。
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return undefined;
    const onWheel = (event: WheelEvent) => {
      const zoomIntent = wheelModeRef.current === 'zoom' || event.ctrlKey || event.metaKey;
      if (!zoomIntent) return;
      event.preventDefault();
      if (!Number.isFinite(event.deltaY) || event.deltaY === 0) return;
      setCamera((prev) => zoomCamera(prev, wheelZoomFactor(event.deltaY)));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);

  const resetView = useCallback(() => {
    touchIdle(3000);
    setCamera(resetCamera());
    setDragging(null);
    gestureRef.current = null;
  }, []);

  const handleKeyDown = useCallback((event: ReactKeyboardEvent<HTMLDivElement>) => {
    const target = event.target as Element | null;
    if (
      target &&
      typeof target.closest === 'function' &&
      target.closest('input, textarea, select, [contenteditable="true"], [data-testid="topology-viewport-controls"]')
    ) {
      return;
    }
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    touchIdle(5000);
    const shift = event.shiftKey;
    let handled = true;
    switch (event.key) {
      case '+':
      case '=':
        setCamera((prev) => zoomCameraByStep(prev, 1));
        break;
      case '-':
      case '_':
        setCamera((prev) => zoomCameraByStep(prev, -1));
        break;
      case '0':
      case 'Escape':
        resetView();
        break;
      case 'ArrowLeft':
        setCamera((prev) => (shift ? panCamera(prev, 36, 0) : orbitCamera(prev, -12, 0)));
        break;
      case 'ArrowRight':
        setCamera((prev) => (shift ? panCamera(prev, -36, 0) : orbitCamera(prev, 12, 0)));
        break;
      case 'ArrowUp':
        setCamera((prev) => (shift ? panCamera(prev, 0, 36) : orbitCamera(prev, 0, 8)));
        break;
      case 'ArrowDown':
        setCamera((prev) => (shift ? panCamera(prev, 0, -36) : orbitCamera(prev, 0, -8)));
        break;
      default:
        handled = false;
    }
    if (handled) event.preventDefault();
  }, [resetView, touchIdle]);

  const onPointerDown = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 && event.button !== 2) return;
    if ((event.target as Element).closest('[data-topology-interactive]')) return;
    const mode = event.button === 2 || event.shiftKey ? 'pan' : 'rotate';
    try {
      event.currentTarget.setPointerCapture?.(event.pointerId);
    } catch {
      /* 指针捕获在无 Pointer Events 的环境下不可用，退回事件冒泡。 */
    }
    gestureRef.current = {
      mode,
      pointerId: pointerIdOf(event),
      startX: event.clientX,
      startY: event.clientY,
      lastX: event.clientX,
      lastY: event.clientY,
      moved: false,
    };
    touchIdle();
    setDragging(mode);
  }, [touchIdle]);

  const onPointerMove = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    const gesture = gestureRef.current;
    if (!gesture) return;
    const pointerId = pointerIdOf(event);
    if (gesture.pointerId !== undefined && pointerId !== undefined && gesture.pointerId !== pointerId) return;
    const totalDx = event.clientX - gesture.startX;
    const totalDy = event.clientY - gesture.startY;
    if (!gesture.moved) {
      if (Math.hypot(totalDx, totalDy) < DRAG_THRESHOLD_PX) return;
      gesture.moved = true;
    }
    const dx = event.clientX - gesture.lastX;
    const dy = event.clientY - gesture.lastY;
    gesture.lastX = event.clientX;
    gesture.lastY = event.clientY;
    if (dx === 0 && dy === 0) return;
    touchIdle();
    if (gesture.mode === 'rotate') setCamera((prev) => orbitCamera(prev, dx * 0.4, dy * 0.3));
    else setCamera((prev) => panCamera(prev, dx, dy));
  }, [touchIdle]);

  const endGesture = useCallback((event?: ReactPointerEvent<HTMLDivElement>) => {
    const gesture = gestureRef.current;
    if (!gesture) return;
    if (event) {
      try {
        if (event.currentTarget.hasPointerCapture?.(event.pointerId)) {
          event.currentTarget.releasePointerCapture(event.pointerId);
        }
      } catch {
        /* 同上：无 Pointer Events 时释放是 no-op。 */
      }
    }
    gestureRef.current = null;
    setDragging(null);
  }, []);

  const width = measured.width > 0 ? measured.width : TOPOLOGY_FALLBACK_DIMS.width;
  const height = measured.height > 0 ? measured.height : TOPOLOGY_FALLBACK_DIMS.height;

  const laneVisibleCount = useMemo(() => {
    const counts: Record<TopologyLaneKey, number> = { external: 0, internal: 0, probe: 0 };
    for (const lane of layout.lanes) counts[lane.key] = lane.nodes.length;
    return counts;
  }, [layout]);

  const projectedNodes = useMemo(() => {
    return layout.nodes.map((ln) => {
      const scene = scenePointForLane(ln.lane, ln.index, laneVisibleCount[ln.lane] || 1);
      const projected = projectTopologyPoint(scene, camera, width, height);
      /** 走廊基座（落在最底层参考平面，用于把节点“钉”在 3D 空间中） */
      const base = projectTopologyPoint({ x: scene.x, y: scene.y, z: -136 }, camera, width, height);
      return { ln, scene, projected, base };
    });
  }, [layout.nodes, laneVisibleCount, camera, width, height]);

  const projectedById = useMemo(() => {
    const map = new Map<string, { p: ProjectedPoint; depth: number }>();
    for (const item of projectedNodes) map.set(item.ln.node.id, { p: item.projected, depth: item.projected.depth });
    return map;
  }, [projectedNodes]);

  const projectedEdges = useMemo(() => {
    const out: { le: LayoutEdge; curve: ReturnType<typeof quadraticCurveFor>; }[] = [];
    for (const le of layout.edges) {
      const source = projectedById.get(le.source);
      const target = projectedById.get(le.target);
      if (!source || !target) continue;
      const dx = target.p.x - source.p.x;
      const dy = target.p.y - source.p.y;
      const distance = Math.hypot(dx, dy) || 1;
      const inset = Math.min(ARROW_INSET_PX, distance * 0.28);
      const arrowTip = { x: target.p.x - (dx / distance) * inset, y: target.p.y - (dy / distance) * inset };
      out.push({ le, curve: quadraticCurveFor(source.p, arrowTip, le.key) });
    }
    return out;
  }, [layout.edges, projectedById]);

  const zoneAnchors = useMemo(() => {
    return LANE_ORDER.map((lane) => {
      const anchor = sceneLabelPointForLane(lane);
      const p = projectTopologyPoint(anchor, camera, width, height);
      const laneLayout = layout.lanes.find((entry) => entry.key === lane);
      return {
        lane,
        x: clampToViewport(p.x, 62, Math.max(62, width - 62)),
        y: clampToViewport(p.y, 44, Math.max(44, height - 44)),
        totalCount: laneLayout?.totalCount ?? 0,
        hiddenCount: laneLayout?.hiddenCount ?? 0,
        visibleCount: laneLayout?.nodes.length ?? 0,
      };
    });
  }, [camera, width, height, layout.lanes]);

  const orbitRings = useMemo(() => {
    return ORBIT_LAYERS.map((ring) => ({
      ...ring,
      points: orbitRingPoints(ring.radius, ring.z, camera, width, height),
    }));
  }, [camera, width, height]);

  const selectedNodeId = selected?.type === 'node' ? selected.id : null;
  const selectedEdgeKey = selected?.type === 'edge' ? selected.key : null;
  const hoverEdgeKey = hover?.type === 'edge' ? hover.key : null;
  const connectedToSelected = useMemo(() => {
    const ids = new Set<string>();
    if (!selectedNodeId) return ids;
    for (const e of layout.edges) {
      if (e.source === selectedNodeId) ids.add(e.target);
      if (e.target === selectedNodeId) ids.add(e.source);
    }
    return ids;
  }, [layout.edges, selectedNodeId]);
  const selectedEdgeEndpoints = useMemo(() => {
    if (!selectedEdgeKey) return null;
    const raw = layout.edges.find((e) => e.key === selectedEdgeKey);
    return raw ? new Set([raw.source, raw.target]) : null;
  }, [layout.edges, selectedEdgeKey]);

  const zoomPercent = Math.round(camera.zoom * 100);
  const readoutYaw = Math.round(camera.yaw);
  const readoutPitch = Math.round(camera.pitch);
  const hintId = `${idPrefix}-topology-hint`;

  return (
    <div
      data-testid="topology-viewport"
      className={cn(
        'tj-topology-viewport tj-topology-viewport--3d',
        dragging && 'is-dragging',
        dragging === 'pan' && 'is-panning',
      )}
      data-zoom={String(zoomPercent)}
      data-yaw={String(camera.yaw)}
      data-pitch={String(camera.pitch)}
      data-pan-x={String(camera.panX)}
      data-pan-y={String(camera.panY)}
      data-motion={activeMotion ? 'on' : 'off'}
      data-auto-orbit={autoOrbit ? 'on' : 'off'}
      data-wheel-mode={wheelMode}
      data-projection="perspective"
      data-zoom-pan-ignore
      data-zoom-pan-wheel-ignore
      role="group"
      aria-label="网络访问关系拓扑图"
      onKeyDown={handleKeyDown}
    >
      <div className="tj-topology-3d-readout-wrap">
        <div className="tj-topology-3d-readout" data-testid="topology-camera-readout">
          <span className="tj-topology-3d-readout__tag">3D 轨道</span>
          <span>偏航 {readoutYaw}°</span>
          <span>俯仰 {readoutPitch}°</span>
          <span>缩放 {zoomPercent}%</span>
          {activeMotion ? (
            <span className="tj-topology-3d-readout__motion" data-testid="topology-motion">
              <span className="tj-topology-3d-motion-dot" aria-hidden /> 动态流转
            </span>
          ) : (
            <span className="tj-topology-3d-readout__paused">静态</span>
          )}
        </div>
      </div>
      <div className="tj-topology-3d-controls">
        <ViewportControls
          percent={zoomPercent}
          onZoomIn={() => setCamera((prev) => zoomCameraByStep(prev, 1))}
          onZoomOut={() => setCamera((prev) => zoomCameraByStep(prev, -1))}
          onReset={resetView}
          canZoomIn={camera.zoom < TOPOLOGY_MAX_ZOOM - 0.001}
          canZoomOut={camera.zoom > TOPOLOGY_MIN_ZOOM + 0.001}
          canReset={isCameraDirty(camera)}
          testIdPrefix="topology-viewport"
          extra={
            <>
            <button
              type="button"
              data-testid="topology-autorotate-toggle"
              aria-pressed={autoOrbit}
              aria-label={autoOrbit ? '暂停自动环绕' : '恢复自动环绕'}
              title={autoOrbit ? '暂停 3D 自动环绕（空闲 3 秒后自动开始）' : '恢复 3D 自动环绕'}
              onClick={() => {
                touchIdle(0);
                setAutoOrbit((v) => !v);
              }}
              className="tj-topology-3d-wheel-mode"
            >
              {autoOrbit ? '环绕中' : '自动环绕'}
            </button>
            <button
              type="button"
              data-testid="topology-wheel-mode"
              aria-pressed={wheelMode === 'zoom'}
              aria-label="切换滚轮行为"
              title={
                wheelMode === 'zoom'
                  ? '普通滚轮缩放画布（再点一次恢复滚动页面）；Ctrl+滚轮始终缩放'
                  : '普通滚轮滚动页面；点击改为滚轮缩放画布，Ctrl+滚轮始终缩放'
              }
              onClick={() => setWheelMode((mode) => (mode === 'zoom' ? 'scroll' : 'zoom'))}
              className="tj-topology-3d-wheel-mode"
            >
              {wheelMode === 'zoom' ? '滚轮缩放' : '滚轮翻页'}
            </button>
            </>
          }
        />
      </div>
      <div
        data-testid="topology-stage"
        ref={stageRef}
        className={cn('tj-topology-stage tj-topology-3d-stage', dragging && 'is-dragging', dragging === 'pan' && 'is-panning')}
        role="application"
        aria-label="三维拓扑舞台：拖拽旋转，Shift+拖拽或右键拖拽平移，方向键旋转，加减键缩放，0 复位"
        aria-describedby={hintId}
        tabIndex={0}
        onPointerDown={onPointerDown}
        onPointerMove={onPointerMove}
        onPointerUp={endGesture}
        onPointerCancel={endGesture}
        onContextMenu={(event) => event.preventDefault()}
      >
        <div
          data-testid="topology-canvas"
          className="tj-topology-3d-canvas"
          style={{ transform: cameraTransform(camera), transformOrigin: '50% 50%' }}
        >
          <svg
            className="tj-topology-svg tj-topology-3d-svg"
            viewBox={`0 0 ${width} ${height}`}
            width="100%"
            height="100%"
            preserveAspectRatio="xMidYMid meet"
            aria-label="三维访问关系投影"
          >
            <defs>
              <radialGradient id={`${idPrefix}-scene-glow`} cx="50%" cy="48%" r="64%">
                <stop offset="0%" stopColor="var(--tj-cyan-500)" stopOpacity="0.12" />
                <stop offset="58%" stopColor="var(--tj-cyan-500)" stopOpacity="0.035" />
                <stop offset="100%" stopColor="var(--tj-bg-1)" stopOpacity="0" />
              </radialGradient>
              {(['normal', 'risky', 'selected', 'active', 'dim'] as const).map((variant) => (
                <marker
                  key={variant}
                  id={`${idPrefix}-arrow-${variant}`}
                  viewBox="0 0 10 10"
                  refX="8.5"
                  refY="5"
                  markerWidth="6.5"
                  markerHeight="6.5"
                  orient="auto"
                >
                  <path className={`tj-topology-arrow tj-topology-arrow--${variant}`} d="M 0 0 L 10 5 L 0 10 Z" />
                </marker>
              ))}
            </defs>
            <rect className="tj-topology-grid" x="0" y="0" width={width} height={height} fill={`url(#${idPrefix}-scene-glow)`} aria-hidden="true" />
            <g className="tj-topology-3d-orbits" aria-hidden="true">
              {orbitRings.map((ring) => (
                <polyline key={ring.className} className={`tj-topology-3d-orbit ${ring.className}`} points={ring.points} fill="none" />
              ))}
            </g>
            <g className="tj-topology-3d-stems" aria-hidden="true">
              {projectedNodes.map(({ ln, projected, base }) => (
                <line
                  key={ln.node.id}
                  x1={projected.x}
                  y1={projected.y}
                  x2={base.x}
                  y2={base.y}
                  stroke={ln.accent}
                  strokeOpacity={0.25}
                />
              ))}
            </g>
            <g className="tj-topology-3d-edges">
              {projectedEdges.map(({ le, curve }) => {
                const isSelectedEdge = selectedEdgeKey === le.key;
                const isHoveredEdge = hoverEdgeKey === le.key;
                const relatedToNode = !selectedNodeId || le.source === selectedNodeId || le.target === selectedNodeId;
                const dim = selectedNodeId
                  ? !relatedToNode
                  : selectedEdgeKey
                    ? !isSelectedEdge
                    : hoverEdgeKey
                      ? !isHoveredEdge
                      : false;
                let marker: 'normal' | 'risky' | 'selected' | 'active' | 'dim' = le.risky ? 'risky' : 'normal';
                if (isSelectedEdge || isHoveredEdge) marker = 'selected';
                else if (selectedNodeId) marker = relatedToNode ? (le.risky ? 'risky' : 'active') : 'dim';
                const label = `${formatBytes(le.edge.bytes)}${le.edge.alert_count > 0 ? ` · 告警 ${le.edge.alert_count}` : ''}`;
                const labelWidth = estimateLabelWidth(label, 10) + 14;
                return (
                  <g
                    key={le.key}
                    data-edge-key={le.key}
                    data-risky={le.risky ? 'true' : 'false'}
                    className={cn(
                      'tj-topology-edge tj-topology-3d-edge',
                      le.risky && 'is-risky',
                      isSelectedEdge && 'is-selected',
                      isHoveredEdge && 'is-active',
                      dim && 'is-dim',
                    )}
                  >
                    {activeMotion && le.risky ? (
                      <path className="tj-topology-edge-glow" d={curve.d} fill="none" strokeWidth={Math.max(3, le.strokeWidth + 4)} />
                    ) : null}
                    <path
                      className={`tj-topology-edge-line tj-topology-edge-line--${le.relation}`}
                      d={curve.d}
                      fill="none"
                      strokeWidth={le.strokeWidth}
                      markerEnd={`url(#${idPrefix}-arrow-${marker})`}
                    />
                    {activeMotion && le.risky ? (
                      <>
                        <path className="tj-topology-edge-flow" d={curve.d} fill="none" strokeWidth={le.strokeWidth} />
                        <path
                          className={`tj-topology-edge-stream tj-topology-edge-stream--${le.relation}`}
                          d={curve.d}
                          fill="none"
                          strokeWidth={Math.max(1.2, le.strokeWidth * 0.72)}
                        />
                        <circle r={Math.max(2.4, le.strokeWidth + 1.2)} className="tj-topology-edge-comet" aria-hidden>
                          <animateMotion dur={`${1.4 + (le.edge.flows % 5) * 0.16}s`} repeatCount="indefinite" path={curve.d} rotate="auto" />
                        </circle>
                        <circle r={Math.max(1.2, le.strokeWidth * 0.5)} className="tj-topology-edge-comet-core" aria-hidden>
                          <animateMotion dur={`${2.2 + (le.edge.flows % 7) * 0.14}s`} begin={`${(le.edge.flows % 3) * 0.3}s`} repeatCount="indefinite" path={curve.d} rotate="auto" />
                        </circle>
                      </>
                    ) : null}
                    {activeMotion && !le.risky ? (
                      <path
                        className={`tj-topology-edge-pulse tj-topology-edge-pulse--${le.relation}`}
                        d={curve.d}
                        fill="none"
                        strokeWidth={Math.max(1, le.strokeWidth * 0.72)}
                      />
                    ) : null}
                    <circle
                      className={`tj-topology-edge-origin tj-topology-edge-origin--${le.relation}${le.risky ? ' is-risky' : ''}`}
                      cx={le.source === le.target ? curve.midX : projectedById.get(le.source)?.p.x ?? curve.midX}
                      cy={le.source === le.target ? curve.midY : projectedById.get(le.source)?.p.y ?? curve.midY}
                      r={3.4}
                    />
                    <path
                      className="tj-topology-edge-hit"
                      data-edge-hit={le.key}
                      d={curve.d}
                      fill="none"
                      stroke="transparent"
                      strokeWidth={HIT_STROKE_WIDTH}
                      pointerEvents="stroke"
                      role="button"
                      tabIndex={0}
                      aria-pressed={isSelectedEdge}
                      aria-label={edgeAriaLabel(le, layout)}
                      onPointerDown={(event) => event.stopPropagation()}
                      onClick={() => onSelectEdge(le.edge)}
                      onKeyDown={(event) => {
                        if (event.key !== 'Enter' && event.key !== ' ') return;
                        event.preventDefault();
                        event.stopPropagation();
                        onSelectEdge(le.edge);
                      }}
                      onPointerEnter={() => setHover({ type: 'edge', key: le.key })}
                      onPointerLeave={() => setHover((prev) => (prev?.type === 'edge' && prev.key === le.key ? null : prev))}
                    />
                    {isSelectedEdge ? (
                      <g data-testid="topology-edge-label" className="tj-topology-3d-edge-label" transform={`translate(${curve.midX}, ${curve.midY})`}>
                        <rect x={-labelWidth / 2} y={-10} width={labelWidth} height={20} rx={5} />
                        <text textAnchor="middle" dominantBaseline="central">
                          {label}
                        </text>
                      </g>
                    ) : null}
                  </g>
                );
              })}
            </g>
          </svg>

          {zoneAnchors.map(({ lane, x, y, totalCount, visibleCount }) => {
            const Icon = LANE_ICONS[lane];
            return (
              <div
                key={lane}
                data-testid={`topology-lane-${lane}`}
                data-lane={lane}
                className={`tj-topology-3d-zone tj-topology-3d-zone--${lane}`}
                style={{ left: `${x}px`, top: `${y}px` }}
              >
                <Icon size={11} aria-hidden />
                <span>{LANE_META[lane].title}</span>
                <span className="tj-topology-3d-zone__count">
                  {visibleCount === totalCount ? totalCount : `${visibleCount}/${totalCount}`} 节点
                </span>
              </div>
            );
          })}

          {zoneAnchors.map(({ lane, x, y, hiddenCount }) => {
            if (hiddenCount <= 0) return null;
            return (
              <button
                key={lane}
                type="button"
                data-topology-interactive
                data-testid={`topology-expand-${lane}`}
                aria-label={`展开${LANE_META[lane].title}其余 ${hiddenCount} 个节点`}
                title={`展开${LANE_META[lane].title}其余 ${hiddenCount} 个节点`}
                onClick={(event) => {
                  event.stopPropagation();
                  expandLane(lane);
                }}
                onPointerDown={(event) => event.stopPropagation()}
                className={`tj-topology-expand tj-topology-3d-expand tj-topology-3d-expand--${lane}`}
                style={{ left: `${x}px`, top: `${clampToViewport(y + 28, 30, Math.max(30, height - 28))}px` }}
              >
                展开其余 {hiddenCount} 个节点
              </button>
            );
          })}

          {projectedNodes.map(({ ln, projected }) => {
            const { node } = ln;
            const severity = nodeSeverity(node);
            const isSelected = selectedNodeId === node.id;
            const dim = selectedEdgeEndpoints
              ? !selectedEdgeEndpoints.has(node.id)
              : selectedNodeId
                ? node.id !== selectedNodeId && !connectedToSelected.has(node.id)
                : false;
            const zIndex = 20 + Math.round(projected.depth / 4);
            return (
              <button
                key={node.id}
                type="button"
                data-topology-interactive
                data-testid={`topology-node-${node.id}`}
                data-lane={ln.lane}
                data-risk={severity ?? undefined}
                data-depth={projected.depth.toFixed(2)}
                data-x={projected.x.toFixed(2)}
                data-y={projected.y.toFixed(2)}
                aria-label={nodeAriaLabel(node)}
                aria-pressed={isSelected}
                title={nodeTooltip(node)}
                className={cn(
                  'tj-topology-3d-node',
                  ln.lane === 'probe' && 'tj-topology-3d-node--probe',
                  severity && 'is-risk',
                  isSelected && 'is-selected',
                  dim && 'is-dim',
                )}
                style={{
                  left: `${projected.x}px`,
                  top: `${projected.y}px`,
                  zIndex: Math.max(6, zIndex),
                  '--node-accent': ln.accent,
                  '--node-scale': Math.max(0.78, Math.min(1.08, projected.perspective)),
                } as CSSProperties}
                onPointerDown={(event) => event.stopPropagation()}
                onClick={() => onSelectNode(node.id)}
                onDoubleClick={(event) => {
                  event.preventDefault();
                  event.stopPropagation();
                  onDrillNode(node);
                }}
                onKeyDown={(event) => {
                  if (event.key !== 'Enter' && event.key !== ' ') return;
                  event.preventDefault();
                  event.stopPropagation();
                  onSelectNode(node.id);
                }}
                onPointerEnter={() => setHover({ type: 'node', id: node.id })}
                onPointerLeave={() => setHover((prev) => (prev?.type === 'node' && prev.id === node.id ? null : prev))}
              >
                {activeMotion && severity && (severity === 'high' || severity === 'critical') ? (
                  <span className="tj-topology-3d-node__pulse" aria-hidden />
                ) : null}
                <span className="tj-topology-3d-node__pin" aria-hidden>
                  <span />
                </span>
                <span className="tj-topology-3d-node__body">
                  <span className="tj-topology-3d-node__name">{nodeDisplayName(node)}</span>
                  <span className="tj-topology-3d-node__sub">{nodeSecondaryText(node)}</span>
                  {isAssetNode(node) && (node.device_type || node.importance || node.status) ? (
                    <span className="tj-topology-3d-node__meta">
                      {[node.device_type, node.importance ? `重要度 ${node.importance}` : null, node.status].filter(Boolean).join(' · ')}
                    </span>
                  ) : null}
                </span>
                {node.alert_count > 0 ? (
                  <span className="tj-topology-3d-node__badge" title={`告警 ${node.alert_count}`}>
                    <AlertTriangle size={9} aria-hidden />
                    {node.alert_count}
                  </span>
                ) : null}
              </button>
            );
          })}
        </div>
      </div>
      <div className="tj-topology-3d-footer">
        <span id={hintId}>
          拖拽旋转 · Shift + 拖拽 / 右键拖拽平移 · 方向键旋转 · Shift + 方向键平移 · ＋ / － 缩放 · 0 复位 · Ctrl + 滚轮缩放
        </span>
      </div>
    </div>
  );
}
