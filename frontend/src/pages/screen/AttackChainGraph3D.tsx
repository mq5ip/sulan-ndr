import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type PointerEvent as ReactPointerEvent } from 'react';
import type { AttackChainEdge, AttackChainNode } from '@/types/ops';
import { KILL_CHAIN_PHASES } from '@/components/domain/KillChainRibbon';
import { cn } from '@/lib/cn';
import { usePrefersReducedMotion } from './hooks';
import { phaseColor, phaseLabel, truncateText } from './utils';
import { ViewportControls } from './components/ViewportControls';
import {
  ATTACK_CHAIN_FALLBACK, INITIAL_ATTACK_CHAIN_CAMERA,
  buildAttackChainScene, buildChainGatePath, buildChainSpinePath, chainEdgeBend, chainEdgeMidpoint, chainEdgePath,
  isAttackChainCameraDirty, layoutAttackChainNodes, trimChainEdge,
} from './attackChain3d';
import {
  cameraTransform, orbitCamera, panCamera, projectTopologyPoint,
  zoomCamera, zoomCameraByStep, type ProjectedPoint, type TopologyCamera,
} from './topology/topology3d';
import { TOPOLOGY_MAX_ZOOM, TOPOLOGY_MIN_ZOOM, wheelZoomFactor } from './topology/topologyView';

export interface AttackChainGraph3DProps {
  nodes: readonly AttackChainNode[];
  edges: readonly AttackChainEdge[];
  selectedNodeKey: string | null;
  selectedPhase: string | null;
  onSelectNode: (key: string) => void;
  /** 事件/窗口切换时复位镜头；同 scope 的实时刷新不会改变相机。 */
  scopeKey?: string;
}

type WheelMode = 'scroll' | 'zoom';
type DragMode = 'rotate' | 'pan';

interface GestureState {
  mode: DragMode;
  pointerId: number;
  startX: number;
  startY: number;
  lastX: number;
  lastY: number;
  moved: boolean;
}

function finiteDelta(value: number): number {
  return Number.isFinite(value) ? value : 0;
}

function edgeDomKey(edge: AttackChainEdge, index: number): string {
  return edge.id != null ? 'id:' + String(edge.id) : edge.src_node_key + '->' + edge.dst_node_key + '#' + String(index);
}

/**
 * 攻击链 3D 路径舞台：阶段门环 + 环上证据节点 + 大圆/方向箭头语义的透视有向边。
 * 使用 t1 同一套 TopologyCamera，不新增 WebGL/three 依赖；实时重绘只更新数据位置，镜头由用户控制。
 */
export function AttackChainGraph3D({
  nodes, edges, selectedNodeKey, selectedPhase, onSelectNode, scopeKey = 'default',
}: AttackChainGraph3DProps) {
  const reduced = usePrefersReducedMotion();
  const graphRef = useRef<HTMLDivElement | null>(null);
  const [camera, setCamera] = useState<TopologyCamera>(() => ({ ...INITIAL_ATTACK_CHAIN_CAMERA }));
  const [wheelMode, setWheelMode] = useState<WheelMode>('scroll');
  const [motionPaused, setMotionPaused] = useState(false);
  const [selectedEdgeKey, setSelectedEdgeKey] = useState<string | null>(null);
  const [dragMode, setDragMode] = useState<DragMode | null>(null);
  const gestureRef = useRef<GestureState | null>(null);
  const [dims, setDims] = useState<{ width: number; height: number }>({ ...ATTACK_CHAIN_FALLBACK });

  const scene = useMemo(() => buildAttackChainScene(nodes, KILL_CHAIN_PHASES), [nodes]);
  const activeMotion = !reduced && !motionPaused;
  const percent = Math.round(camera.zoom * 100);
  const dirty = isAttackChainCameraDirty(camera);

  // 只有 scopeKey 改变（事件、窗口等）才复位交互状态；依赖刻意为最小集合。
  useEffect(() => {
    setCamera({ ...INITIAL_ATTACK_CHAIN_CAMERA });
    setWheelMode('scroll');
    setMotionPaused(false);
    setSelectedEdgeKey(null);
    gestureRef.current = null;
    setDragMode(null);
  }, [scopeKey]);

  useEffect(() => {
    setSelectedEdgeKey(null);
  }, [selectedNodeKey, selectedPhase]);

  const edgeKeys = useMemo(() => edges.map((edge, i) => edgeDomKey(edge, i)), [edges]);
  useEffect(() => {
    if (selectedEdgeKey && !edgeKeys.includes(selectedEdgeKey)) setSelectedEdgeKey(null);
  }, [edgeKeys, selectedEdgeKey]);

  useLayoutEffect(() => {
    const el = graphRef.current;
    if (!el) return undefined;
    const measure = () => {
      const rect = el.getBoundingClientRect();
      // 用真实舞台尺寸作为 viewBox；若把 200px 的矮舞台强行抬到 260 再让 SVG 等比缩小，
      // 卡片与文字会无故缩到 77%。真正的自适应交给 layoutAttackChainNodes 处理。
      const measuredWidth = Math.round(rect.width);
      const measuredHeight = Math.round(rect.height);
      const width = measuredWidth > 0 ? Math.max(240, measuredWidth) : ATTACK_CHAIN_FALLBACK.width;
      const height = measuredHeight > 0 ? Math.max(160, measuredHeight) : ATTACK_CHAIN_FALLBACK.height;
      setDims((prev) => (prev.width === width && prev.height === height ? prev : { width, height }));
    };
    measure();
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== 'undefined') {
      ro = new ResizeObserver(measure);
      ro.observe(el);
    }
    window.addEventListener('resize', measure);
    return () => {
      ro?.disconnect();
      window.removeEventListener('resize', measure);
    };
  }, []);

  const resetView = useCallback(() => {
    setCamera({ ...INITIAL_ATTACK_CHAIN_CAMERA });
  }, []);
  const zoomIn = useCallback(() => setCamera((c) => zoomCameraByStep(c, 1)), []);
  const zoomOut = useCallback(() => setCamera((c) => zoomCameraByStep(c, -1)), []);

  // 普通滚轮默认归还页面/纵向滚动；仅在显式缩放模式或 Ctrl/Meta+滚轮时拦截并缩放。
  useEffect(() => {
    const el = graphRef.current;
    if (!el) return undefined;
    const onWheel = (event: WheelEvent) => {
      const zoomIntent = wheelMode === 'zoom' || event.ctrlKey || event.metaKey;
      if (!zoomIntent) return;
      event.preventDefault();
      setCamera((c) => zoomCamera(c, wheelZoomFactor(finiteDelta(event.deltaY))));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [wheelMode]);

  const onKeyDown = useCallback((event: KeyboardEvent<HTMLDivElement>) => {
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
    const target = event.target as HTMLElement | null;
    if (target?.closest?.('input,textarea,select,[contenteditable="true"],[data-testid="attack-chain-viewport-controls"],[data-ac-controls]')) return;
    const key = event.key;
    const step = event.shiftKey ? 36 : 12;
    if (key === '+' || key === '=') setCamera((c) => zoomCameraByStep(c, 1));
    else if (key === '-' || key === '_') setCamera((c) => zoomCameraByStep(c, -1));
    else if (key === '0' || key === 'Escape') resetView();
    else if (key === 'ArrowLeft') setCamera((c) => event.shiftKey ? panCamera(c, step, 0) : orbitCamera(c, -12, 0));
    else if (key === 'ArrowRight') setCamera((c) => event.shiftKey ? panCamera(c, -step, 0) : orbitCamera(c, 12, 0));
    else if (key === 'ArrowUp') setCamera((c) => event.shiftKey ? panCamera(c, 0, step) : orbitCamera(c, 0, -8));
    else if (key === 'ArrowDown') setCamera((c) => event.shiftKey ? panCamera(c, 0, -step) : orbitCamera(c, 0, 8));
    else return;
    event.preventDefault();
  }, [resetView]);

  const beginGesture = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 && event.button !== 2) return;
    const target = event.target as Element | null;
    // 根图的 data-zoom-pan-ignore 是给外层大屏 useZoomPan 的标记，不能据此拒绝画布自身手势。
    if (target?.closest?.('[data-ac-no-drag],[data-ac-controls]')) return;
    event.preventDefault();
    const mode: DragMode = event.button === 2 || event.shiftKey ? 'pan' : 'rotate';
    try { event.currentTarget.setPointerCapture?.(event.pointerId); } catch { /* jsdom / detached pointer */ }
    gestureRef.current = {
      mode, pointerId: event.pointerId, startX: event.clientX, startY: event.clientY,
      lastX: event.clientX, lastY: event.clientY, moved: false,
    };
    setDragMode(mode);
  }, []);

  const moveGesture = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    const g = gestureRef.current;
    if (!g || g.pointerId !== event.pointerId) return;
    const dx = event.clientX - g.lastX;
    const dy = event.clientY - g.lastY;
    if (!g.moved) {
      if (Math.hypot(event.clientX - g.startX, event.clientY - g.startY) < 3) return;
      g.moved = true;
    }
    g.lastX = event.clientX;
    g.lastY = event.clientY;
    if (g.mode === 'rotate') setCamera((c) => orbitCamera(c, dx * 0.4, dy * 0.3));
    else setCamera((c) => panCamera(c, dx, dy));
  }, []);

  const endGesture = useCallback((event: ReactPointerEvent<HTMLDivElement>) => {
    const g = gestureRef.current;
    if (!g || g.pointerId !== event.pointerId) return;
    gestureRef.current = null;
    setDragMode(null);
    try { event.currentTarget.releasePointerCapture?.(event.pointerId); } catch { /* already released */ }
  }, []);

  const width = dims.width;
  const height = dims.height;
  const rawProjected = useMemo(() => {
    const map = new Map<string, ProjectedPoint>();
    for (const n of scene.nodes) map.set(n.key, projectTopologyPoint(n.point, camera, width, height));
    return map;
  }, [scene, camera, width, height]);

  // 是否保留原始透视由“初始相机 + 当前容器”决定，并与用户旋转解耦：
  // 1024/1920 等宽裕视口仍看到原来的透视走廊；1280/768/390 则持续使用完整避碰的自适应网格，
  // 不会因为一次拖拽旋转突然在两种布局间跳变。
  const preferProjected = useMemo(() => {
    const atInitial = new Map<string, ProjectedPoint>();
    for (const n of scene.nodes) atInitial.set(n.key, projectTopologyPoint(n.point, INITIAL_ATTACK_CHAIN_CAMERA, width, height));
    return layoutAttackChainNodes(scene, atInitial, width, height).mode === 'projected';
  }, [scene, width, height]);
  const nodeLayout = useMemo(
    () => layoutAttackChainNodes(scene, rawProjected, width, height, { allowProjected: preferProjected }),
    [scene, rawProjected, width, height, preferProjected],
  );
  const nodeWidth = nodeLayout.nodeWidth;
  const nodeHeight = nodeLayout.nodeHeight;
  // 后续连线/命中区全部使用同一次适配后的中心点；depth 仍来自实时透视，供层级与测试观察。
  const projected = useMemo(() => {
    const map = new Map<string, ProjectedPoint>();
    for (const n of scene.nodes) {
      const raw = rawProjected.get(n.key);
      const placed = nodeLayout.positions.get(n.key);
      if (raw) map.set(n.key, placed ? { ...raw, x: placed.x, y: placed.y } : raw);
    }
    return map;
  }, [scene, rawProjected, nodeLayout]);

  const visiblePhase = useCallback((key: string) => !selectedPhase || scene.byKey.get(key)?.phaseKey === selectedPhase, [scene, selectedPhase]);
  const edgeGeometry = useMemo(() => edges.flatMap((edge, idx) => {
    const key = edgeDomKey(edge, idx);
    const source = scene.byKey.get(edge.src_node_key);
    const target = scene.byKey.get(edge.dst_node_key);
    const sourcePoint = scene.byKey.get(edge.src_node_key) ? projected.get(source!.key) : undefined;
    const targetPoint = scene.byKey.get(edge.dst_node_key) ? projected.get(target!.key) : undefined;
    if (!source || !target || !sourcePoint || !targetPoint) return [];
    const trimmed = trimChainEdge(sourcePoint, targetPoint, nodeWidth, nodeHeight, 3);
    const start = trimmed?.start ?? { x: sourcePoint.x, y: sourcePoint.y };
    const end = trimmed?.end ?? { x: targetPoint.x, y: targetPoint.y };
    const bend = chainEdgeBend(idx);
    return [{ edge, idx, key, source, target, start, end, bend, d: chainEdgePath(start, end, bend) }];
  }), [edges, scene, projected, nodeWidth, nodeHeight]);

  const selectedEdge = edges.find((edge, idx) => edgeDomKey(edge, idx) === selectedEdgeKey) ?? null;
  const selectedEdgeEnds = selectedEdgeKey ? (() => {
    const g = edgeGeometry.find((item) => item.key === selectedEdgeKey);
    return g ? { source: g.source.node, target: g.target.node } : null;
  })() : null;

  const renderNodes = useMemo(() => scene.nodes
    .map((n) => ({ n, p: projected.get(n.key), depth: projected.get(n.key)?.depth ?? 0 }))
    .sort((a, b) => a.depth - b.depth), [scene, projected]);

  return (
    <div className={cn('tj-ac-3d relative flex min-h-0 min-w-0 flex-1 flex-col', dragMode && 'tj-ac-3d--dragging')} data-motion={activeMotion ? 'on' : 'off'}>
      <div
        ref={graphRef}
        role="group"
        aria-label="攻击链 3D 路径图：阶段门环与有向连线展示攻击推进。拖拽旋转，Shift 或右键拖拽平移，+/− 缩放，0 复位；普通滚轮用于页面滚动。"
        aria-describedby="attack-chain-3d-hint"
        tabIndex={0}
        data-testid="attack-chain-graph"
        data-projection="3d-perspective"
        data-layout={nodeLayout.mode}
        data-layout-columns={nodeLayout.columns}
        data-layout-rows={nodeLayout.rows}
        data-card-width={nodeWidth}
        data-card-height={nodeHeight}
        data-zoom={camera.zoom.toFixed(3)}
        data-yaw={camera.yaw.toFixed(1)}
        data-pitch={camera.pitch.toFixed(1)}
        data-pan-x={Math.round(camera.panX)}
        data-pan-y={Math.round(camera.panY)}
        data-motion={activeMotion ? 'on' : 'off'}
        data-wheel-mode={wheelMode}
        data-zoom-pan-ignore
        data-zoom-pan-wheel-ignore
        className="tj-viewport tj-screen-scroll tj-ac-3d-stage relative min-h-0 min-w-0 flex-1 touch-none select-none overflow-hidden outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[color:var(--tj-cyan-500)]"
        onKeyDown={onKeyDown}
        onPointerDown={beginGesture}
        onPointerMove={moveGesture}
        onPointerUp={endGesture}
        onPointerCancel={endGesture}
        onContextMenu={(e) => e.preventDefault()}
      >
        <div className="pointer-events-none absolute left-3 top-2 z-10 flex flex-wrap items-center gap-2 font-mono text-[9px] uppercase tracking-[0.12em] text-ink-4">
          <span data-testid="attack-chain-camera-readout">3D · 偏航 {Math.round(camera.yaw)}° · 俯仰 {Math.round(camera.pitch)}°</span>
          <span className={cn('tj-ac-3d-motion-pill', activeMotion && 'is-on')} data-testid="attack-chain-motion-state">{reduced ? '减少动效' : motionPaused ? '动效已暂停' : '方向流转中'}</span>
        </div>
        <div data-testid="attack-chain-canvas" className="tj-ac-3d-canvas absolute inset-0" style={{ transform: cameraTransform(camera) }}>
          <svg
            role="img"
            aria-label="攻击链 3D 路径图：透视阶段门环、节点和带箭头的关系边"
            width="100%"
            height="100%"
            viewBox={'0 0 ' + String(Math.max(1, width)) + ' ' + String(Math.max(1, height))}
            preserveAspectRatio="xMidYMid meet"
            className="tj-topology-svg tj-ac-3d-svg block h-full w-full"
          >
            <defs>
              <radialGradient id="tj-ac-3d-floor-glow" cx="50%" cy="50%" r="64%">
                <stop offset="0%" stopColor="var(--tj-cyan-500)" stopOpacity="0.13" />
                <stop offset="62%" stopColor="var(--tj-cyan-500)" stopOpacity="0.035" />
                <stop offset="100%" stopColor="var(--tj-cyan-500)" stopOpacity="0" />
              </radialGradient>
              <marker id="tj-ac-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                <path d="M 0 0 L 8 4 L 0 8 Z" fill="color-mix(in srgb, var(--tj-sev-info) 72%, transparent)" />
              </marker>
              <marker id="tj-ac-arrow-active" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                <path d="M 0 0 L 8 4 L 0 8 Z" fill="var(--tj-cyan-500)" />
              </marker>
              <marker id="tj-ac-arrow-dim" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                <path d="M 0 0 L 8 4 L 0 8 Z" fill="color-mix(in srgb, var(--tj-sev-info) 28%, transparent)" />
              </marker>
              <marker id="tj-ac-arrow-selected" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
                <path d="M 0 0 L 8 4 L 0 8 Z" fill="var(--tj-cyan-500)" />
              </marker>
            </defs>
            <g data-testid="attack-chain-viewport" data-projection="3d-perspective">
              <ellipse aria-hidden="true" className="tj-topology-grid tj-ac-3d-floor" cx={width / 2} cy={height / 2} rx={width * 0.46} ry={height * 0.38} fill="url(#tj-ac-3d-floor-glow)" />
              <path aria-hidden="true" className="tj-ac-3d-spine" d={buildChainSpinePath(scene.columns, camera, width, height)} fill="none" opacity={nodeLayout.mode === 'packed' ? 0.35 : undefined} />
              {scene.columns.map((col, ci) => {
                const dim = selectedPhase != null && selectedPhase !== col.key;
                const phaseIdx = KILL_CHAIN_PHASES.findIndex((p) => p.key === col.key);
                const title = projectTopologyPoint(col.titlePoint, camera, width, height);
                const ring = buildChainGatePath(col, camera, width, height);
                return (
                  <g key={col.key} data-phase-key={col.key} className={cn('tj-ac-3d-phase', dim && 'is-dim')} opacity={dim ? 0.28 : nodeLayout.mode === 'packed' ? 0.46 : 1}>
                    <path className="tj-ac-3d-gate" d={ring} fill="none" stroke={col.color} strokeWidth={selectedPhase === col.key ? 2 : 1.15} strokeDasharray={col.count <= 1 ? '4 5' : undefined} />
                    {nodeLayout.mode === 'projected' ? (
                      <>
                        <circle cx={title.x} cy={title.y} r={2.2} fill={col.color} />
                        <text className="tj-ac-3d-phase-label" x={title.x} y={title.y - 9} textAnchor="middle" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontSize={10} letterSpacing="0.1em" fill={selectedPhase === col.key ? col.color : 'var(--tj-text-3)'}>
                          {String(phaseIdx + 1).padStart(2, '0') + ' · ' + col.label + ' · ' + String(col.count)}
                        </text>
                      </>
                    ) : null}
                  </g>
                );
              })}
              {/* packed 时原始透视图环只作低亮度环境背景；阶段标签跟随实际卡片，避免标签与节点错位。 */}
              {nodeLayout.mode === 'packed' ? scene.columns.map((col) => {
                const dim = selectedPhase != null && selectedPhase !== col.key;
                const phaseIdx = KILL_CHAIN_PHASES.findIndex((p) => p.key === col.key);
                const tag = String(phaseIdx + 1).padStart(2, '0') + ' · ' + col.label + ' · ' + String(col.count);
                return scene.nodes.filter((n) => n.phaseKey === col.key).map((n) => {
                  const placed = nodeLayout.positions.get(n.key);
                  if (!placed) return null;
                  return (
                    <text key={'packed-phase-' + n.key} className="tj-ac-3d-phase-label tj-ac-3d-packed-phase-label" data-packed-phase={col.key} data-packed-node={n.key} x={placed.x} y={placed.y - nodeHeight / 2 - 8} textAnchor="middle" opacity={dim ? 0.28 : 1} fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontSize={10} letterSpacing="0.08em" fill={selectedPhase === col.key ? col.color : 'var(--tj-text-3)'}>
                      {tag}
                    </text>
                  );
                });
              }) : null}
              <g className="tj-ac-3d-edges">
                {edgeGeometry.map(({ edge, idx, key, source, target, start, bend, d, end }) => {
                  const touchesSelected = Boolean(selectedNodeKey) && (edge.src_node_key === selectedNodeKey || edge.dst_node_key === selectedNodeKey);
                  const phaseVisible = visiblePhase(source.key) || visiblePhase(target.key);
                  const isSelectedEdge = selectedEdgeKey === key;
                  const active = phaseVisible && (selectedEdgeKey ? isSelectedEdge : touchesSelected);
                  const dim = !phaseVisible || Boolean(selectedEdgeKey && !isSelectedEdge) || (Boolean(selectedNodeKey) && !isSelectedEdge && !touchesSelected);
                  const marker = isSelectedEdge ? 'tj-ac-arrow-selected' : active ? 'tj-ac-arrow-active' : dim ? 'tj-ac-arrow-dim' : 'tj-ac-arrow';
                  const stroke = active ? 'var(--tj-cyan-500)' : 'color-mix(in srgb, var(--tj-sev-info) 58%, transparent)';
                  const flow = activeMotion && phaseVisible && (active || !selectedNodeKey) && !dim;
                  const relationText = edge.relation || edge.label || '关联';
                  const sourceLabel = source.node.label || source.node.node_key || '未命名节点';
                  const targetLabel = target.node.label || target.node.node_key || '未命名节点';
                  const conf = edge.confidence != null ? Math.round(edge.confidence * 100) : null;
                  return (
                    <g key={key} data-testid="attack-chain-edge-group" data-edge-key={key} data-risky={source.node.risk_score != null || target.node.risk_score != null ? 'true' : 'false'} className={cn('tj-ac-3d-edge', active && 'is-active', dim && 'is-dim', isSelectedEdge && 'is-selected')}>
                      {active ? <path className="tj-ac-edge-halo" d={d} fill="none" stroke="var(--tj-cyan-500)" strokeWidth={6} strokeOpacity={0.17} strokeLinecap="round" aria-hidden="true" /> : null}
                      <path
                        d={d}
                        fill="none"
                        stroke={stroke}
                        strokeWidth={isSelectedEdge ? 2.3 : active ? 1.8 : 1.15}
                        strokeOpacity={dim ? 0.22 : active ? 1 : 0.68}
                        strokeLinecap="round"
                        markerEnd={'url(#' + marker + ')'}
                        className={cn('tj-ac-edge', activeMotion && phaseVisible && 'tj-ac-edge--flow', dim && 'is-dim')}
                        data-testid="attack-chain-edge"
                        aria-hidden="true"
                      />
                      {flow ? <circle r={isSelectedEdge ? 2.8 : 2} fill="var(--tj-cyan-500)" className="tj-ac-edge-particle" aria-hidden="true"><animateMotion dur={(1.35 + (idx % 4) * 0.22).toFixed(2) + 's'} begin={'-' + ((idx % 5) * 0.24).toFixed(2) + 's'} repeatCount="indefinite" path={d} /></circle> : null}
                      <path
                        d={d}
                        fill="none"
                        stroke="transparent"
                        strokeWidth={15}
                        className="tj-ac-edge-hit"
                        data-testid="attack-chain-edge-hit"
                        data-edge-key={key}
                        data-ac-no-drag
                        role="button"
                        tabIndex={phaseVisible ? 0 : -1}
                        aria-pressed={isSelectedEdge}
                        aria-label={'路径关系：' + sourceLabel + ' → ' + targetLabel + '，' + relationText + (conf != null ? '，置信度 ' + String(conf) + '%' : '') + '。点击查看关系详情'}
                        onClick={(event) => { event.stopPropagation(); if (phaseVisible) setSelectedEdgeKey(key); }}
                        onKeyDown={(event) => {
                          if (!phaseVisible) return;
                          if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); event.stopPropagation(); setSelectedEdgeKey(key); }
                        }}
                        onPointerDown={(event) => event.stopPropagation()}
                      />
                    </g>
                  );
                })}
              </g>
              <g className="tj-ac-3d-nodes">
                {renderNodes.map(({ n, p }, globalIdx) => {
                  if (!p) return null;
                  const node = n.node;
                  const color = phaseColor(n.phaseKey);
                  const selected = n.key === selectedNodeKey;
                  const visible = visiblePhase(n.key);
                  const label = node.label || node.node_key || '未命名节点';
                  const kindText = [node.kind, node.mitre_technique].filter(Boolean).join(' · ');
                  const sub = kindText || phaseLabel(n.phaseKey);
                  const order = node.order_index != null ? node.order_index : globalIdx;
                  const conf = node.confidence != null ? Math.round(node.confidence * 100) : null;
                  const aria = label + '，阶段：' + phaseLabel(n.phaseKey) + (conf != null ? '，置信度 ' + String(conf) + '%' : '') + (node.is_inferred ? '，推断节点' : '');
                  const headerY = Math.round(nodeHeight * 0.271);
                  const titleY = Math.round(nodeHeight * 0.5625);
                  const subY = nodeHeight - 9;
                  const titleLimit = Math.min(9, Math.max(4, Math.floor((nodeWidth - 18) / 11.5)));
                  const subLimit = Math.min(19, Math.max(8, Math.floor((nodeWidth - 18) / 5.2)));
                  return (
                    <g
                      key={n.key}
                      data-testid="attack-chain-node"
                      data-node-key={n.key}
                      data-phase-key={n.phaseKey}
                      data-depth={p.depth.toFixed(1)}
                      data-x={p.x.toFixed(1)}
                      data-y={p.y.toFixed(1)}
                      data-ac-no-drag
                      data-zoom-pan-ignore
                      transform={'translate(' + String(p.x - nodeWidth / 2) + ', ' + String(p.y - nodeHeight / 2) + ')'}
                      className={cn('tj-ac-node tj-ac-3d-node', selected && 'is-selected', !visible && 'is-dim')}
                      role="button"
                      tabIndex={visible ? 0 : -1}
                      aria-label={aria}
                      aria-pressed={selected}
                      onClick={(event) => {
                        event.stopPropagation();
                        if (visible) { setSelectedEdgeKey(null); onSelectNode(n.key); }
                      }}
                      onKeyDown={(event) => {
                        if (!visible) return;
                        if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); event.stopPropagation(); setSelectedEdgeKey(null); onSelectNode(n.key); }
                      }}
                      onPointerDown={(event) => event.stopPropagation()}
                      style={{ opacity: visible ? 1 : 0.18, pointerEvents: visible ? undefined : 'none' }}
                    >
                      <title>{label + ' · ' + phaseLabel(n.phaseKey) + (conf != null ? ' · 置信度 ' + String(conf) + '%' : '') + (node.is_inferred ? ' · 推断' : '')}</title>
                      {selected ? <rect className="tj-selected-pulse" x={-4} y={-4} width={nodeWidth + 8} height={nodeHeight + 8} rx={6} fill="none" stroke={color} strokeWidth={1.2} strokeOpacity={0.85} /> : null}
                      <rect className="tj-ac-node-box" width={nodeWidth} height={nodeHeight} rx={4} fill={selected ? 'color-mix(in srgb, var(--tj-bg-3) 96%, transparent)' : 'var(--tj-bg-2)'} stroke={selected ? color : 'color-mix(in srgb, ' + color + ' 55%, transparent)'} strokeWidth={selected ? 1.6 : 1} strokeDasharray={node.is_inferred ? '4 3' : undefined} />
                      <rect x={0} y={0} width={3} height={nodeHeight} rx={1.5} fill={color} />
                      <text x={10} y={headerY} fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontSize={8.5} fill="color-mix(in srgb, var(--tj-sev-info) 78%, var(--tj-bg-0))">{String(Number(order) + 1).padStart(2, '0')}</text>
                      {conf != null ? <text x={nodeWidth - 7} y={headerY} textAnchor="end" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontSize={8.5} fill={conf >= 80 ? 'var(--tj-ok)' : 'var(--tj-sev-info)'}>{String(conf) + '%'}</text> : null}
                      <text x={10} y={titleY} fontSize={11.5} fontWeight={600} fill={selected ? 'var(--tj-text-1)' : 'var(--tj-text-2)'}>{truncateText(label, titleLimit)}</text>
                      <text x={10} y={subY} fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" fontSize={8.5} fill="var(--tj-sev-info)">{truncateText(sub, subLimit)}</text>
                    </g>
                  );
                })}
              </g>
            </g>
          </svg>
        </div>
        {selectedEdgeKey && selectedEdgeEnds ? (
          <div className="tj-ac-3d-edge-detail absolute bottom-3 left-3 z-30 w-[310px] max-w-[calc(100%-1.5rem)] rounded-md border p-3" role="region" aria-label="选中路径关系详情" data-testid="attack-chain-edge-detail" data-ac-no-drag onPointerDown={(e) => e.stopPropagation()}>
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="font-mono text-[9px] uppercase tracking-[0.18em] text-ink-4">DIRECTED RELATION · 选中路径</div>
                <div className="mt-1 truncate text-sm font-semibold text-ink-1">{selectedEdge?.relation || selectedEdge?.label || '关联'}</div>
              </div>
              <button type="button" className="tj-ac-3d-close" aria-label="关闭关系详情" title="关闭关系详情" data-testid="attack-chain-edge-close" onClick={() => setSelectedEdgeKey(null)}>×</button>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-ink-2">
              <button type="button" className="tj-ac-3d-endpoint" data-testid="attack-chain-edge-source" onClick={() => { setSelectedEdgeKey(null); onSelectNode(scene.nodes.find((n) => n.node === selectedEdgeEnds.source)?.key ?? selectedEdge?.src_node_key ?? ''); }}>{selectedEdgeEnds.source.label || selectedEdgeEnds.source.node_key || '起点'} <span aria-hidden="true">→</span></button>
              <span className="truncate font-mono text-ink-3">{selectedEdgeEnds.target.label || selectedEdgeEnds.target.node_key || '终点'}</span>
            </div>
            <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-1 font-mono text-[10px] text-ink-3">
              <span>发起 · {selectedEdgeEnds.source.label || selectedEdgeEnds.source.node_key}</span>
              <span>到达 · {selectedEdgeEnds.target.label || selectedEdgeEnds.target.node_key}</span>
              {selectedEdge?.confidence != null ? <span>置信度 {Math.round(selectedEdge.confidence * 100)}%</span> : <span>置信度未提供</span>}
            </div>
            <div className="mt-2 flex items-center gap-2 text-[10px] text-ink-4">
              <button type="button" className="tj-ac-3d-endpoint" data-testid="attack-chain-edge-target" onClick={() => { setSelectedEdgeKey(null); onSelectNode(scene.nodes.find((n) => n.node === selectedEdgeEnds.target)?.key ?? selectedEdge?.dst_node_key ?? ''); }}>定位到达节点</button>
              <span>点击右侧节点证据可下钻告警、事件与全流量</span>
            </div>
          </div>
        ) : null}
        <div id="attack-chain-3d-hint" className="pointer-events-none absolute bottom-1.5 left-3 right-3 z-10 truncate font-mono text-[10px] text-ink-4">
          拖拽旋转 · Shift/右键拖拽平移 · Ctrl+滚轮或切换「滚轮缩放」缩放 · 普通滚轮翻页 · 方向键旋转 · +/− 缩放 · 0 复位 · 点击边查看关系
        </div>
      </div>
      <div className="absolute right-2 top-2 z-20 flex items-center gap-1.5" data-ac-controls data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
        <ViewportControls
          percent={percent}
          onZoomIn={zoomIn}
          onZoomOut={zoomOut}
          onReset={resetView}
          canZoomIn={camera.zoom < TOPOLOGY_MAX_ZOOM}
          canZoomOut={camera.zoom > TOPOLOGY_MIN_ZOOM}
          canReset={dirty}
          testIdPrefix="attack-chain-viewport"
          showResetLabel={false}
          extra={(
            <>
              <button type="button" className="tj-ac-3d-extra-btn" data-testid="attack-chain-motion-toggle" aria-pressed={reduced || motionPaused} disabled={reduced} title={reduced ? '系统已开启减少动效脚本' : motionPaused ? '恢复方向飞线' : '暂停方向飞线'} onClick={() => setMotionPaused((v) => !v)}>{reduced ? '已减少动效' : motionPaused ? '恢复动效' : '暂停动效'}</button>
              <button type="button" className="tj-ac-3d-extra-btn" data-testid="attack-chain-wheel-mode" aria-pressed={wheelMode === 'zoom'} title="默认普通滚轮翻页；开启后滚轮缩放 3D 路径" onClick={() => setWheelMode((m) => m === 'zoom' ? 'scroll' : 'zoom')}>{wheelMode === 'zoom' ? '滚轮缩放' : '滚轮翻页'}</button>
            </>
          )}
        />
      </div>
    </div>
  );
}
