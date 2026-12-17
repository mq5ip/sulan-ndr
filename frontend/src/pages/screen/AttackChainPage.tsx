import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import {
  ArrowUpRight,
  Bell,
  Clock,
  Crosshair,
  ExternalLink,
  GitBranch,
  RefreshCw,
  Search,
  ShieldAlert,
  Workflow,
} from 'lucide-react';
import { incidentsApi } from '@/api/ops/incidents';
import { dashboardsApi } from '@/api/ops/dashboards';
import { KILL_CHAIN_PHASES } from '@/components/domain/KillChainRibbon';
import { tacticLabel } from '@/components/domain/MitreBadge';
import { SeverityBadge, normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { Button } from '@/components/ui/Button';
import { cn } from '@/lib/cn';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import type { AttackChainEdge, AttackChainNode, IncidentRecord } from '@/types/ops';
import type { ScreenWindow } from '@/types/screen';
import { usePrefersReducedMotion, useScreenLive, useScreenWindow } from './hooks';
import { useZoomPan } from './useZoomPan';
import { ViewportControls } from './components/ViewportControls';
import { screenQueryRefetchInterval, screenWindowRange, withAbortSignal } from './realtime';
import { phaseColor, phaseLabel, severityHex, truncateText } from './utils';
import {
  ScreenBadge,
  ScreenEmpty,
  ScreenError,
  ScreenFreshness,
  ScreenHeader,
  ScreenPanel,
  ScreenSkeleton,
  ScreenWindowSwitch,
  type ScreenBadgeTone,
} from './components/ScreenUI';

// ---------------------------------------------------------------------------
// 常量与纯函数
// ---------------------------------------------------------------------------
const INCIDENT_STATUS_LABEL: Record<string, string> = {
  open: '待处置',
  investigating: '调查中',
  contained: '已遏制',
  resolved: '已解决',
  closed: '已关闭',
};

function incidentStatusLabel(status: string | null | undefined): string {
  if (!status) return '未知状态';
  return INCIDENT_STATUS_LABEL[status] ?? status;
}

function statusTone(status: string | null | undefined): ScreenBadgeTone {
  switch (status) {
    case 'open':
      return 'danger';
    case 'investigating':
      return 'gold';
    case 'contained':
      return 'cyan';
    case 'resolved':
      return 'ok';
    default:
      return 'muted';
  }
}

function errorText(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === 'string' && err) return err;
  if (err && typeof err === 'object') {
    const maybe = err as { message?: unknown; detail?: unknown };
    if (typeof maybe.message === 'string' && maybe.message) return maybe.message;
    if (typeof maybe.detail === 'string' && maybe.detail) return maybe.detail;
  }
  return fallback;
}

function phaseKeyOf(phase: string | null | undefined): string {
  if (!phase) return 'unknown';
  const found = KILL_CHAIN_PHASES.find((p) => p.key === phase || p.label === phase);
  return found?.key ?? 'unknown';
}

function timelineToneColor(eventType?: string | null): string {
  const t = (eventType ?? '').toLowerCase();
  if (t.includes('alert')) return 'var(--tj-cinnabar-500)';
  if (t.includes('status') || t.includes('resolve') || t.includes('close')) return 'var(--tj-gold-500)';
  if (t.includes('comment') || t.includes('note')) return 'var(--tj-cyan-500)';
  if (t.includes('chain') || t.includes('attack')) return 'var(--tj-simulated)';
  if (t.includes('create')) return 'var(--tj-ok)';
  return 'var(--tj-ink-3)';
}

function nodeRefLink(node: AttackChainNode): { to?: string; label?: string } {
  const id = node.ref_id;
  if (!node.ref_type || id == null || String(id) === '') return {};
  switch (node.ref_type) {
    case 'alert':
      return { to: '/alerts/' + id, label: '告警 #' + id };
    case 'incident':
      return { to: '/events/' + id, label: '事件 #' + id };
    case 'asset':
      return { to: '/assets/' + id, label: '资产 #' + id };
    case 'ioc':
      return { to: '/intel?tab=iocs&q=' + encodeURIComponent(String(id)), label: 'IOC #' + id };
    default:
      return { label: node.ref_type + ' #' + id };
  }
}

function stringifyValue(v: unknown): string {
  if (v === null || v === undefined) return '—';
  if (typeof v === 'string') return v || '—';
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return String(v);
  }
}

function evidenceEntriesOf(evidence: unknown): { key: string; value: string }[] {
  if (evidence === null || evidence === undefined) return [];
  if (typeof evidence !== 'object' || Array.isArray(evidence)) {
    return [{ key: 'value', value: stringifyValue(evidence) }];
  }
  return Object.entries(evidence as Record<string, unknown>).map(([key, value]) => ({
    key,
    value: stringifyValue(value),
  }));
}

// ---------------------------------------------------------------------------
// 路径图布局：节点按 Kill Chain 阶段分列，从左上到右下推进
// ---------------------------------------------------------------------------
const NODE_W = 138;
const NODE_H = 46;
const COL_W = 172;
const ROW_H = 62;
const PAD_X = 30;
const HEAD_H = 34;
const PAD_Y = 18;

interface PositionedNode {
  node: AttackChainNode;
  key: string;
  phaseKey: string;
  x: number;
  y: number;
  col: number;
}

interface GraphColumn {
  key: string;
  label: string;
  color: string;
  count: number;
  x: number;
}

interface GraphLayout {
  width: number;
  height: number;
  nodes: PositionedNode[];
  byKey: Map<string, PositionedNode>;
  columns: GraphColumn[];
}

function buildLayout(nodes: AttackChainNode[]): GraphLayout {
  const groups = new Map<string, AttackChainNode[]>();
  for (const n of nodes) {
    const pk = phaseKeyOf(n.phase);
    const list = groups.get(pk);
    if (list) list.push(n);
    else groups.set(pk, [n]);
  }
  const phases = KILL_CHAIN_PHASES.filter((p) => (groups.get(p.key)?.length ?? 0) > 0);
  const columns: GraphColumn[] = phases.map((p) => ({
    key: p.key,
    label: p.label,
    color: p.color,
    count: groups.get(p.key)?.length ?? 0,
    x: 0,
  }));
  const maxRows = columns.reduce((m, c) => Math.max(m, c.count), 0) || 1;
  const width = Math.max(560, PAD_X * 2 + columns.length * COL_W);
  const height = Math.max(280, HEAD_H + maxRows * ROW_H + PAD_Y);
  const contentH = height - HEAD_H - PAD_Y;
  const positioned: PositionedNode[] = [];
  const byKey = new Map<string, PositionedNode>();
  const seen = new Map<string, number>();
  columns.forEach((col, ci) => {
    const list = [...(groups.get(col.key) ?? [])].sort(
      (a, b) => (a.order_index ?? a.id ?? 0) - (b.order_index ?? b.id ?? 0),
    );
    const colX = PAD_X + ci * COL_W + COL_W / 2;
    col.x = colX;
    const colH = list.length * ROW_H;
    const top = HEAD_H + (contentH - colH) / 2;
    list.forEach((node, ri) => {
      const base = node.node_key || 'node-' + String(node.id ?? positioned.length);
      const dup = seen.get(base) ?? 0;
      seen.set(base, dup + 1);
      const key = dup === 0 ? base : base + '__' + String(dup);
      const p: PositionedNode = {
        node,
        key,
        phaseKey: col.key,
        x: colX,
        y: top + ri * ROW_H + ROW_H / 2,
        col: ci,
      };
      positioned.push(p);
      byKey.set(key, p);
    });
  });
  return { width, height, nodes: positioned, byKey, columns };
}

function edgePath(a: PositionedNode, b: PositionedNode): string {
  const dx = b.x - a.x;
  if (dx > 1) {
    const sx = a.x + NODE_W / 2;
    const sy = a.y;
    const tx = b.x - NODE_W / 2;
    const ty = b.y;
    const c = Math.max(28, Math.abs(tx - sx) * 0.45);
    return 'M ' + sx + ' ' + sy + ' C ' + (sx + c) + ' ' + sy + ', ' + (tx - c) + ' ' + ty + ', ' + tx + ' ' + ty;
  }
  if (dx < -1) {
    const sx = a.x - NODE_W / 2;
    const sy = a.y;
    const tx = b.x + NODE_W / 2;
    const ty = b.y;
    const c = Math.max(36, Math.abs(tx - sx) * 0.32);
    const lift = 44 + Math.min(80, Math.abs(dx) * 0.06);
    return 'M ' + sx + ' ' + sy + ' C ' + (sx - c) + ' ' + (sy + lift) + ', ' + (tx + c) + ' ' + (ty + lift) + ', ' + tx + ' ' + ty;
  }
  const down = b.y >= a.y;
  const sx = a.x;
  const sy = a.y + (down ? NODE_H / 2 : -NODE_H / 2);
  const tx = b.x;
  const ty = b.y + (down ? -NODE_H / 2 : NODE_H / 2);
  const bulge = 30;
  return 'M ' + sx + ' ' + sy + ' C ' + (sx + bulge) + ' ' + sy + ', ' + (tx + bulge) + ' ' + ty + ', ' + tx + ' ' + ty;
}

function EvidenceSection({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section>
      <h3 className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-ink-4">
        <span className="h-2.5 w-[2px] rounded-full bg-cyan-500/70" aria-hidden />
        {title}
      </h3>
      {children}
    </section>
  );
}

/**
 * 节点详情的 ATT&CK 映射。技术、战术任一存在即可渲染；纯战术节点显示中文战术名，
 * 同时保留后端返回的原始战术编号，避免只识别 T 编号时把无技术的战术节点整段隐藏。
 */
export function NodeMitreMapping({ mitre_tactic, mitre_technique }: { mitre_tactic?: string | null; mitre_technique?: string | null }) {
  const tactic = (mitre_tactic ?? '').trim();
  const technique = (mitre_technique ?? '').trim();
  if (!tactic && !technique) return null;
  const label = tacticLabel(tactic);
  return (
    <EvidenceSection title="MITRE ATT&CK 映射">
      <div className="flex flex-wrap items-center gap-1.5" data-testid="attack-chain-node-mitre">
        {technique ? (
          <span
            className="inline-flex h-6 items-center gap-1 rounded-sm border border-[color-mix(in_srgb,var(--tj-simulated)_38%,transparent)] bg-[color-mix(in_srgb,var(--tj-simulated)_10%,transparent)] px-1.5 font-mono text-[10px] text-simulated"
            title="MITRE ATT&CK 技术"
          >
            <Crosshair size={10} aria-hidden />
            {technique}
          </span>
        ) : null}
        {tactic ? (
          <span
            className="inline-flex h-6 items-center gap-1 rounded-sm border border-[color-mix(in_srgb,var(--tj-gold-500)_38%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_9%,transparent)] px-1.5 font-mono text-[10px] text-gold-500"
            title="MITRE ATT&CK 战术"
          >
            <span>{label}</span>
            {label !== tactic ? <span className="text-[9px] opacity-70">{tactic}</span> : null}
          </span>
        ) : null}
      </div>
    </EvidenceSection>
  );
}

// ---------------------------------------------------------------------------
// 路径图 SVG
// ---------------------------------------------------------------------------
function GraphView({
  layout,
  edges,
  selectedNodeKey,
  selectedPhase,
  onSelectNode,
}: {
  layout: GraphLayout;
  edges: AttackChainEdge[];
  selectedNodeKey: string | null;
  selectedPhase: string | null;
  onSelectNode: (key: string) => void;
}) {
  const visiblePhase = (key: string) => !selectedPhase || layout.byKey.get(key)?.phaseKey === selectedPhase;
  const reduced = usePrefersReducedMotion();
  const viewportRef = useRef<HTMLDivElement | null>(null);
  const {
    view,
    dims,
    percent,
    zoomIn,
    zoomOut,
    reset,
    focusOn,
    onKeyDown,
    handlers,
    canZoomIn,
    canZoomOut,
    isDefault,
  } = useZoomPan({
    contentWidth: layout.width,
    contentHeight: layout.height,
    minZoom: 1,
    maxZoom: 4,
    containerRef: viewportRef,
  });

  // 选中节点（点击阶段筛选、切换事件或图内点击）时，把该节点移到视口中心。
  // 视口状态只在这里因“选中变化 / 视口尺寸变化”被定位；数据刷新本身不会重置用户的缩放与平移。
  const lastFocusRef = useRef<string | null>(null);
  useEffect(() => {
    if (!selectedNodeKey) {
      lastFocusRef.current = null;
      return;
    }
    const target = layout.byKey.get(selectedNodeKey);
    if (!target) return;
    if (!(dims.viewportWidth > 0) || !(dims.viewportHeight > 0)) return;
    const focusKey = selectedNodeKey + '@' + Math.round(dims.viewportWidth) + 'x' + Math.round(dims.viewportHeight);
    if (lastFocusRef.current === focusKey) return;
    lastFocusRef.current = focusKey;
    focusOn(target.x, target.y);
  }, [selectedNodeKey, layout, dims.viewportWidth, dims.viewportHeight, focusOn]);

  return (
    <div className="relative flex min-h-0 min-w-0 flex-1 flex-col" data-motion={reduced ? 'off' : 'on'}>
      <div
        ref={viewportRef}
        role="group"
        aria-label="攻击链路径图：节点按 Kill Chain 阶段分列，连线表示攻击推进关系。拖拽平移，滚轮或双指缩放，方向键平移，加减号缩放，0 复位。"
        tabIndex={0}
        data-testid="attack-chain-graph"
        data-zoom={view.k.toFixed(3)}
        data-pan-x={Math.round(view.tx)}
        data-pan-y={Math.round(view.ty)}
        className="tj-viewport tj-screen-scroll relative min-h-0 flex-1 touch-none select-none overflow-hidden outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[color:var(--tj-cyan-500)]"
        onKeyDown={onKeyDown}
        {...handlers}
      >
        <svg
          role="img"
          aria-label="攻击链路径图：节点按 Kill Chain 阶段分列，连线表示攻击推进关系"
          width="100%"
          height="100%"
          viewBox={'0 0 ' + String(Math.max(1, Math.round(dims.viewportWidth))) + ' ' + String(Math.max(1, Math.round(dims.viewportHeight)))}
          preserveAspectRatio="xMidYMid meet"
          className="block h-full w-full"
        >
        <defs>
          <marker id="tj-ac-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
            <path d="M 0 0 L 8 4 L 0 8 Z" fill="color-mix(in srgb, var(--tj-sev-info) 72%, transparent)" />
          </marker>
          <marker id="tj-ac-arrow-active" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
            <path d="M 0 0 L 8 4 L 0 8 Z" fill="var(--tj-cyan-500)" />
          </marker>
          <marker id="tj-ac-arrow-dim" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" markerUnits="userSpaceOnUse" orient="auto-start-reverse">
            <path d="M 0 0 L 8 4 L 0 8 Z" fill="color-mix(in srgb, var(--tj-sev-info) 28%, transparent)" />
          </marker>
        </defs>

        <g data-testid="attack-chain-viewport" transform={'translate(' + String(view.tx) + ' ' + String(view.ty) + ') scale(' + String(view.k) + ')'}>
        {layout.columns.map((col, i) => {
          const dim = selectedPhase != null && selectedPhase !== col.key;
          const phaseIdx = KILL_CHAIN_PHASES.findIndex((p) => p.key === col.key);
          return (
            <g key={col.key} opacity={dim ? 0.35 : 1}>
              {i > 0 ? (
                <line
                  x1={PAD_X + i * COL_W}
                  y1={HEAD_H - 12}
                  x2={PAD_X + i * COL_W}
                  y2={layout.height - 8}
                  stroke="color-mix(in srgb, var(--tj-cyan-500) 14%, transparent)"
                  strokeDasharray="2 5"
                />
              ) : null}
              <text
                x={col.x}
                y={18}
                textAnchor="middle"
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontSize={10}
                letterSpacing="0.12em"
                fill={selectedPhase === col.key ? col.color : 'var(--tj-sev-info)'}
              >
                {String(phaseIdx + 1).padStart(2, '0') + ' · ' + col.label}
              </text>
              <text
                x={col.x}
                y={29}
                textAnchor="middle"
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontSize={8.5}
                fill="color-mix(in srgb, var(--tj-sev-info) 78%, var(--tj-bg-0))"
              >
                {col.count + ' 节点'}
              </text>
            </g>
          );
        })}

        {edges.map((edge, idx) => {
          const a = layout.byKey.get(edge.src_node_key);
          const b = layout.byKey.get(edge.dst_node_key);
          if (!a || !b) return null;
          const touchesSelected =
            Boolean(selectedNodeKey) && (edge.src_node_key === selectedNodeKey || edge.dst_node_key === selectedNodeKey);
          const phaseVisible = visiblePhase(a.key) || visiblePhase(b.key);
          const active = touchesSelected && phaseVisible;
          const dim = !phaseVisible || (Boolean(selectedNodeKey) && !touchesSelected);
          const marker = active ? 'tj-ac-arrow-active' : dim ? 'tj-ac-arrow-dim' : 'tj-ac-arrow';
          const stroke = active ? 'var(--tj-cyan-500)' : 'color-mix(in srgb, var(--tj-sev-info) 58%, transparent)';
          return (
            <path
              key={edge.id != null ? String(edge.id) : edge.src_node_key + '->' + edge.dst_node_key + '-' + String(idx)}
              d={edgePath(a, b)}
              fill="none"
              stroke={stroke}
              strokeWidth={active ? 1.7 : 1.1}
              strokeOpacity={dim ? 0.2 : active ? 1 : 0.66}
              markerEnd={'url(#' + marker + ')'}
              className={cn('tj-ac-edge', active && !reduced && 'tj-ac-edge--flow')}
              data-testid="attack-chain-edge"
            />
          );
        })}

        {layout.nodes.map((p, globalIdx) => {
          const n = p.node;
          const color = phaseColor(p.phaseKey);
          const selected = p.key === selectedNodeKey;
          const visible = visiblePhase(p.key);
          const label = n.label || n.node_key || '未命名节点';
          const kindText = [n.kind, n.mitre_technique].filter(Boolean).join(' · ');
          const sub = kindText || phaseLabel(p.phaseKey);
          const order = n.order_index != null ? n.order_index : globalIdx;
          const conf = n.confidence != null ? Math.round(n.confidence * 100) : null;
          const aria =
            label +
            '，阶段：' +
            phaseLabel(p.phaseKey) +
            (conf != null ? '，置信度 ' + String(conf) + '%' : '') +
            (n.is_inferred ? '，推断节点' : '');
          return (
            <g
              key={p.key}
              data-testid="attack-chain-node"
              data-node-key={p.key}
              data-zoom-pan-ignore
              transform={'translate(' + String(p.x - NODE_W / 2) + ', ' + String(p.y - NODE_H / 2) + ')'}
              className="tj-ac-node"
              role="button"
              tabIndex={visible ? 0 : -1}
              aria-label={aria}
              aria-pressed={selected}
              onClick={() => {
                if (visible) onSelectNode(p.key);
              }}
              onKeyDown={(e) => {
                if (!visible) return;
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelectNode(p.key);
                }
              }}
              style={{ opacity: visible ? 1 : 0.18, pointerEvents: visible ? undefined : 'none' }}
            >
              <title>
                {label +
                  ' · ' +
                  phaseLabel(p.phaseKey) +
                  (conf != null ? ' · 置信度 ' + String(conf) + '%' : '') +
                  (n.is_inferred ? ' · 推断' : '')}
              </title>
              {selected ? (
                <rect
                  className="tj-selected-pulse"
                  x={-4}
                  y={-4}
                  width={NODE_W + 8}
                  height={NODE_H + 8}
                  rx={6}
                  fill="none"
                  stroke={color}
                  strokeWidth={1.2}
                  strokeOpacity={0.85}
                />
              ) : null}
              <rect
                className="tj-ac-node-box"
                width={NODE_W}
                height={NODE_H}
                rx={4}
                fill={selected ? 'color-mix(in srgb, var(--tj-bg-3) 96%, transparent)' : 'var(--tj-bg-2)'}
                stroke={selected ? color : 'color-mix(in srgb, ' + color + ' 55%, transparent)'}
                strokeWidth={selected ? 1.6 : 1}
                strokeDasharray={n.is_inferred ? '4 3' : undefined}
              />
              <rect x={0} y={0} width={3} height={NODE_H} rx={1.5} fill={color} />
              <text
                x={10}
                y={13}
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontSize={8.5}
                fill="color-mix(in srgb, var(--tj-sev-info) 78%, var(--tj-bg-0))"
              >
                {String(order + 1).padStart(2, '0')}
              </text>
              {conf != null ? (
                <text
                  x={NODE_W - 7}
                  y={13}
                  textAnchor="end"
                  fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                  fontSize={8.5}
                  fill={conf >= 80 ? 'var(--tj-ok)' : 'var(--tj-sev-info)'}
                >
                  {String(conf) + '%'}
                </text>
              ) : null}
              <text x={10} y={27} fontSize={11.5} fontWeight={600} fill={selected ? 'var(--tj-text-1)' : 'var(--tj-text-2)'}>
                {truncateText(label, 9)}
              </text>
              <text
                x={10}
                y={39}
                fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                fontSize={8.5}
                fill="var(--tj-sev-info)"
              >
                {truncateText(sub, 19)}
              </text>
            </g>
          );
        })}
        </g>
      </svg>
        <div className="pointer-events-none absolute bottom-1.5 left-3 z-10 hidden font-mono text-[10px] text-ink-4 sm:block">
          滚轮 / 双指缩放 · 拖拽平移 · 双击放大 · 点击节点查看证据 · 0 复位
        </div>
      </div>
      <div className="absolute right-2 top-2 z-20">
        <ViewportControls
          percent={percent}
          onZoomIn={zoomIn}
          onZoomOut={zoomOut}
          onReset={reset}
          canZoomIn={canZoomIn}
          canZoomOut={canZoomOut}
          canReset={!isDefault}
          testIdPrefix="attack-chain-viewport"
          showResetLabel={false}
        />
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 页面：攻击链大屏
// ---------------------------------------------------------------------------
export default function AttackChainPage() {
  const navigate = useNavigate();
  const [sp, setSp] = useSearchParams();
  // T78：默认实时（最近 60 秒）；支持 1H/6H/24H/7D/30D（30D 无 start/end，保持原查询语义）
  const [win, setWin] = useScreenWindow('realtime');
  const incidentParam = sp.get('incident');
  const incidentParamId = incidentParam && /^\d+$/.test(incidentParam) ? incidentParam : null;
  const [keyword, setKeyword] = useState('');
  const [selectedPhase, setSelectedPhase] = useState<string | null>(null);
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);

  // WS 实时：事件/告警/攻击链更新时失效 ['screen', ...] 查询（600ms 合并）；非实时窗口不失效（T78）
  useScreenLive({ window: win });

  const incidentsQ = useQuery({
    queryKey: ['screen', 'attack-chain', 'incidents', win],
    queryFn: ({ signal }) => {
      const range = screenWindowRange(win);
      return withAbortSignal(
        incidentsApi.list({ page_size: 100, sort: '-last_seen', ...(range ?? {}) }),
        signal,
      );
    },
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });
  const incidents = useMemo<IncidentRecord[]>(() => incidentsQ.data?.items ?? [], [incidentsQ.data]);

  // 攻击链索引：/incidents 列表项不含 latest_attack_chain，用 /dashboards/attack-chains 获取已生成链的事件集合
  const chainsIndexQ = useQuery({
    queryKey: ['screen', 'attack-chain', 'chain-index', win],
    queryFn: ({ signal }) => dashboardsApi.attackChains({ window: win, limit: 20 }, signal),
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    retry: 1,
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });
  const chainIncidentIds = useMemo<Set<number>>(() => {
    const set = new Set<number>();
    for (const c of chainsIndexQ.data?.chains ?? []) {
      if (c.incident_id != null) set.add(c.incident_id);
    }
    return set;
  }, [chainsIndexQ.data]);

  // 选中事件：URL ?incident=ID 优先（事件工作台联动）；否则默认选最近带攻击链的事件
  const selectedId = useMemo<string | null>(() => {
    if (incidentParamId) return incidentParamId;
    if (incidents.length === 0) return null;
    const withChain = incidents.find((i) => chainIncidentIds.has(i.id) || Boolean(i.latest_attack_chain));
    return String((withChain ?? incidents[0]).id);
  }, [incidentParamId, incidents, chainIncidentIds]);

  const listIncident = useMemo(
    () => incidents.find((i) => String(i.id) === selectedId) ?? null,
    [incidents, selectedId],
  );

  const incidentDetailQ = useQuery({
    queryKey: ['screen', 'attack-chain', 'incident', selectedId, win],
    queryFn: ({ signal }) => withAbortSignal(incidentsApi.get(selectedId as string), signal),
    enabled: Boolean(selectedId) && !listIncident && !incidentsQ.isLoading,
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    retry: 1,
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });
  const incident: IncidentRecord | null = listIncident ?? incidentDetailQ.data ?? null;

  const paramMissing =
    Boolean(incidentParamId) && !incidentsQ.isLoading && !listIncident && incidentDetailQ.isError;

  const chainEnabled =
    Boolean(selectedId) && !paramMissing && (Boolean(listIncident) || Boolean(incidentParamId) || incidentDetailQ.isSuccess);

  const chainQ = useQuery({
    queryKey: ['screen', 'attack-chain', 'chain', selectedId, win],
    queryFn: ({ signal }) => withAbortSignal(incidentsApi.attackChain(selectedId as string), signal),
    enabled: chainEnabled,
    staleTime: win === 'realtime' ? 2_000 : 5_000,
    retry: 1,
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });

  const timelineQ = useQuery({
    queryKey: ['screen', 'attack-chain', 'timeline', selectedId, win],
    queryFn: ({ signal }) => withAbortSignal(incidentsApi.timeline(selectedId as string), signal),
    enabled: chainEnabled,
    staleTime: win === 'realtime' ? 2_000 : 5_000,
    retry: 1,
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });

  const chain = chainQ.data?.chain ?? null;
  const nodes = useMemo<AttackChainNode[]>(() => chainQ.data?.nodes ?? [], [chainQ.data]);
  const edges = useMemo<AttackChainEdge[]>(() => chainQ.data?.edges ?? [], [chainQ.data]);
  const layout = useMemo(() => buildLayout(nodes), [nodes]);

  // 切换事件时重置筛选与选中节点
  useEffect(() => {
    setSelectedPhase(null);
    setSelectedNodeKey(null);
  }, [selectedId]);

  // 攻击链加载后自动选中第一个节点
  useEffect(() => {
    const list = chainQ.data?.nodes ?? [];
    if (list.length === 0) {
      setSelectedNodeKey(null);
      return;
    }
    setSelectedNodeKey((prev) => {
      if (prev && list.some((n) => n.node_key === prev)) return prev;
      return list[0].node_key || null;
    });
  }, [chainQ.data]);

  const selectedNode = useMemo<AttackChainNode | null>(() => {
    if (!selectedNodeKey) return null;
    return layout.byKey.get(selectedNodeKey)?.node ?? nodes.find((n) => n.node_key === selectedNodeKey) ?? null;
  }, [selectedNodeKey, layout, nodes]);

  const phaseCounts = useMemo<Record<string, number>>(() => {
    const m: Record<string, number> = {};
    for (const n of nodes) {
      const pk = phaseKeyOf(n.phase);
      m[pk] = (m[pk] ?? 0) + 1;
    }
    return m;
  }, [nodes]);

  const activePhaseCount = KILL_CHAIN_PHASES.filter((p) => (phaseCounts[p.key] ?? 0) > 0).length;

  const chainReadyCount = useMemo(
    () =>
      incidents.filter(
        (i) =>
          chainIncidentIds.has(i.id) ||
          Boolean(i.latest_attack_chain) ||
          (String(i.id) === selectedId && Boolean(chainQ.data?.chain)),
      ).length,
    [incidents, chainIncidentIds, selectedId, chainQ.data],
  );

  const filteredIncidents = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    if (!kw) return incidents;
    return incidents.filter((i) =>
      [i.title, i.incident_uid, i.attack_type, i.src_ip, i.dst_ip, ...(i.tags ?? [])].some((v) =>
        (v ?? '').toLowerCase().includes(kw),
      ),
    );
  }, [incidents, keyword]);

  const timelineItems = useMemo(() => {
    const items = [...(timelineQ.data?.items ?? [])];
    items.sort((a, b) => {
      const ta = Date.parse(a.event_time || a.created_at || '');
      const tb = Date.parse(b.event_time || b.created_at || '');
      const va = Number.isFinite(ta) ? ta : 0;
      const vb = Number.isFinite(tb) ? tb : 0;
      return va - vb || a.id - b.id;
    });
    return items;
  }, [timelineQ.data]);

  const mitreAll = useMemo(() => {
    const set = new Set<string>();
    for (const n of nodes) {
      if (n.mitre_technique) set.add(n.mitre_technique);
      else if (n.mitre_tactic) set.add(n.mitre_tactic);
    }
    for (const t of incident?.mitre_tactics ?? []) {
      if (t) set.add(t);
    }
    return Array.from(set);
  }, [nodes, incident]);
  const mitreChips = mitreAll.slice(0, 3);

  const selectedRef = selectedNode ? nodeRefLink(selectedNode) : {};
  const evidenceEntries = useMemo(() => evidenceEntriesOf(selectedNode?.evidence), [selectedNode]);
  const relatedEdges = useMemo(() => {
    if (!selectedNode?.node_key) return [];
    return edges.filter((e) => e.src_node_key === selectedNode.node_key || e.dst_node_key === selectedNode.node_key);
  }, [edges, selectedNode]);

  const selectIncident = useCallback(
    (id: number) => {
      setSp(
        (prev) => {
          const next = new URLSearchParams(prev);
          next.set('incident', String(id));
          return next;
        },
        { replace: true },
      );
    },
    [setSp],
  );

  const clearIncidentParam = useCallback(() => {
    setSp(
      (prev) => {
        const next = new URLSearchParams(prev);
        next.delete('incident');
        return next;
      },
      { replace: true },
    );
  }, [setSp]);

  const togglePhase = (key: string) => {
    const next = selectedPhase === key ? null : key;
    setSelectedPhase(next);
    if (next) {
      const first = layout.nodes.find((p) => p.phaseKey === next);
      if (first) setSelectedNodeKey(first.key);
    }
  };

  const resetFocus = () => {
    setSelectedPhase(null);
    const first = layout.nodes[0];
    if (first) setSelectedNodeKey(first.key);
  };

  const handleNodeSelect = useCallback(
    (key: string) => {
      setSelectedNodeKey(key);
      // 点击阶段筛选之外的节点时自动取消阶段过滤，避免节点被淡化而无法聚焦
      setSelectedPhase((prev) => {
        if (!prev) return prev;
        const node = layout.byKey.get(key)?.node;
        return node && phaseKeyOf(node.phase) === prev ? prev : null;
      });
    },
    [layout],
  );

  const refreshing =
    incidentsQ.isFetching ||
    chainsIndexQ.isFetching ||
    chainQ.isFetching ||
    timelineQ.isFetching ||
    incidentDetailQ.isFetching;
  const refreshAll = () => {
    void incidentsQ.refetch();
    if (chainsIndexQ.isEnabled) void chainsIndexQ.refetch();
    if (selectedId) {
      void chainQ.refetch();
      void timelineQ.refetch();
    }
    if (incidentDetailQ.isEnabled) void incidentDetailQ.refetch();
  };

  const initialLoading = incidentsQ.isLoading && incidents.length === 0 && !incidentParamId;
  const listFailed = incidentsQ.isError && incidents.length === 0 && !incidentParamId;
  const noIncidents = !selectedId && !initialLoading && !listFailed;
  const chainLoading = chainQ.isLoading && !chainQ.data;
  const chainError = chainQ.isError ? errorText(chainQ.error, '攻击链加载失败，请稍后重试') : null;
  const timelineError = timelineQ.isError ? errorText(timelineQ.error, '时间线加载失败，请稍后重试') : null;

  const incidentTitle = incident?.title ?? chain?.title ?? (selectedId ? '事件 #' + selectedId : '未选择事件');
  const noneLabel = '—';

  return (
    <div className="flex h-full min-h-0 flex-col gap-3" data-testid="attack-chain-page">
      <ScreenHeader
        eyebrow="SCREEN · 04 / ATTACK-CHAIN"
        title="攻击链"
        description="以 Kill Chain 十个阶段还原事件攻击路径：阶段泳道、节点证据、MITRE ATT&CK 映射与事件时间线联动。"
      >
        <ScreenFreshness
          updatedAt={incidentsQ.dataUpdatedAt || chainsIndexQ.dataUpdatedAt || null}
          isError={incidentsQ.isError || chainsIndexQ.isError || chainQ.isError || timelineQ.isError}
          loading={initialLoading}
        />
        <ScreenWindowSwitch value={win} onChange={(w: ScreenWindow) => setWin(w)} />
        <ScreenBadge tone="cyan" dot title="已生成攻击链的事件数 / 当前事件列表总数">
          {'已生成链 ' + String(chainReadyCount) + ' / ' + String(incidents.length)}
        </ScreenBadge>
        <Button
          variant="secondary"
          size="sm"
          icon={<RefreshCw size={13} aria-hidden />}
          loading={refreshing}
          onClick={refreshAll}
          data-testid="attack-chain-refresh"
        >
          刷新
        </Button>
      </ScreenHeader>

      {initialLoading ? (
        <div className="tj-screen-grid grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-12" data-testid="attack-chain-loading" aria-busy="true">
          <div className="col-span-1 flex min-h-0 min-w-0 xl:col-span-3">
            <ScreenPanel className="flex-1">
              <ScreenSkeleton rows={8} />
            </ScreenPanel>
          </div>
          <div className="col-span-1 flex min-h-0 min-w-0 flex-col gap-3 md:col-span-2 xl:col-span-6">
            <ScreenPanel className="shrink-0">
              <ScreenSkeleton rows={2} className="py-2" />
            </ScreenPanel>
            <ScreenPanel className="flex-1">
              <ScreenSkeleton rows={5} />
            </ScreenPanel>
          </div>
          <div className="col-span-1 flex min-h-0 min-w-0 flex-col gap-3 xl:col-span-3">
            <ScreenPanel className="flex-1">
              <ScreenSkeleton rows={6} />
            </ScreenPanel>
            <ScreenPanel className="flex-1">
              <ScreenSkeleton rows={4} />
            </ScreenPanel>
          </div>
        </div>
      ) : listFailed ? (
        <ScreenPanel className="flex-1" data-testid="attack-chain-list-error">
          <ScreenError
            message={errorText(incidentsQ.error, '事件列表加载失败，请检查后端服务')}
            onRetry={() => void incidentsQ.refetch()}
            retrying={incidentsQ.isFetching}
          />
        </ScreenPanel>
      ) : paramMissing ? (
        <ScreenPanel className="flex-1" data-testid="attack-chain-missing">
          <div className="flex h-full flex-col items-center justify-center gap-3 p-4">
            <ScreenError
              className="h-auto min-h-0"
              message={
                '事件 #' + String(incidentParamId) + ' 不存在或无法访问，可能已被删除或链接有误。'
              }
              onRetry={() => {
                void incidentDetailQ.refetch();
                void chainQ.refetch();
              }}
              retrying={incidentDetailQ.isFetching || chainQ.isFetching}
            />
            <Button variant="secondary" size="sm" onClick={clearIncidentParam}>
              查看最近事件
            </Button>
          </div>
        </ScreenPanel>
      ) : noIncidents ? (
        <ScreenPanel className="flex-1" data-testid="attack-chain-empty">
          <ScreenEmpty
            className="h-full"
            icon={<ShieldAlert size={20} aria-hidden />}
            title="暂无事件与攻击链"
            description="当前没有可展示的事件记录。告警升级为事件并完成攻击链关联后，将在此呈现阶段泳道、攻击路径与节点证据。"
            action={
              <Button
                variant="secondary"
                size="sm"
                icon={<RefreshCw size={12} aria-hidden />}
                loading={incidentsQ.isFetching}
                onClick={() => void incidentsQ.refetch()}
              >
                刷新事件
              </Button>
            }
          />
        </ScreenPanel>
      ) : (
        <div className="tj-screen-grid grid min-h-0 flex-1 grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-12" data-testid="attack-chain-grid">
          {/* 左：事件选择 */}
          <div className="col-span-1 flex min-h-0 min-w-0 flex-col xl:col-span-3">
            <ScreenPanel
              className="flex-1"
              bodyClassName="flex min-h-0 flex-col"
              title="事件列表"
              eyebrow="INCIDENTS"
              subtitle={'共 ' + String(incidentsQ.data?.total ?? incidents.length) + ' 起'}
              actions={
                <button
                  type="button"
                  onClick={() => void incidentsQ.refetch()}
                  aria-label="刷新事件列表"
                  title="刷新事件列表"
                  className="flex h-7 w-7 items-center justify-center rounded-sm border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                >
                  <RefreshCw size={12} className={cn(incidentsQ.isFetching && 'animate-spin')} aria-hidden />
                </button>
              }
              data-testid="attack-chain-incident-panel"
            >
              <div className="shrink-0 px-3 pb-2 pt-0.5">
                <label className="relative flex items-center">
                  <Search size={13} className="pointer-events-none absolute left-2.5 text-ink-4" aria-hidden />
                  <input
                    type="search"
                    value={keyword}
                    onChange={(e) => setKeyword(e.target.value)}
                    placeholder="搜索事件 / UID / 攻击类型 / IP…"
                    aria-label="筛选事件列表"
                    className="h-8 w-full rounded-md border border-line-1 bg-bg-2/80 pl-8 pr-2.5 text-small text-ink-1 placeholder:text-ink-4 focus:border-[color-mix(in_srgb,var(--tj-cyan-500)_55%,transparent)] focus:outline-none"
                  />
                </label>
              </div>
              {incidentsQ.isLoading && incidents.length === 0 ? (
                <ScreenSkeleton rows={6} />
              ) : filteredIncidents.length === 0 ? (
                <ScreenEmpty
                  title={keyword ? '没有匹配的事件' : '暂无事件'}
                  description={
                    keyword ? '尝试更换关键词，或清空搜索查看全部事件。' : '告警升级为事件后会出现在此处。'
                  }
                />
              ) : (
                <div
                  className="tj-screen-scroll min-h-0 flex-1 overflow-y-auto border-t border-line-1/60"
                  data-testid="attack-chain-incident-list"
                >
                  {filteredIncidents.map((inc) => {
                    const active = String(inc.id) === selectedId;
                    const sev = normalizeSeverity(inc.severity);
                    const hasChain =
                      chainIncidentIds.has(inc.id) ||
                      Boolean(inc.latest_attack_chain) ||
                      (String(inc.id) === selectedId && Boolean(chainQ.data?.chain));
                    return (
                      <button
                        key={inc.id}
                        type="button"
                        onClick={() => selectIncident(inc.id)}
                        aria-current={active ? 'true' : undefined}
                        data-testid="attack-chain-incident-item"
                        data-incident-id={inc.id}
                        className={cn(
                          'relative flex w-full flex-col gap-1 border-b border-line-1/50 px-3 py-2 text-left transition-colors focus-visible:outline-none',
                          active
                            ? 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_11%,transparent)]'
                            : 'hover:bg-bg-3/60',
                        )}
                      >
                        {active ? (
                          <span className="absolute inset-y-0 left-0 w-[2px] bg-cyan-500" aria-hidden />
                        ) : null}
                        <div className="flex min-w-0 items-center gap-2">
                          <span
                            className="h-2 w-2 shrink-0 rounded-[2px]"
                            style={{ background: severityHex(inc.severity) }}
                            title={'严重级：' + severityLabel(sev)}
                            aria-hidden
                          />
                          <span
                            className={cn(
                              'min-w-0 flex-1 truncate text-small',
                              active ? 'font-medium text-ink-1' : 'text-ink-2',
                            )}
                            title={inc.title}
                          >
                            {inc.title}
                          </span>
                          {inc.risk_score != null ? (
                            <span
                              className="tj-nums shrink-0 font-mono text-[11px] text-ink-3"
                              title="风险分"
                            >
                              {Math.round(inc.risk_score)}
                            </span>
                          ) : null}
                        </div>
                        <div className="flex min-w-0 items-center gap-1.5 pl-4 text-caption text-ink-3">
                          <span className="truncate">{inc.attack_type || '未分类'}</span>
                          <span className="text-ink-4" aria-hidden>
                            ·
                          </span>
                          <span className="shrink-0">{incidentStatusLabel(inc.status)}</span>
                          <span className="ml-auto shrink-0 font-mono text-[10px] text-ink-4">
                            {formatRelativeTime(inc.last_seen)}
                          </span>
                        </div>
                        <div className="flex min-w-0 items-center gap-1.5 pl-4">
                          <span className="min-w-0 flex-1 truncate font-mono text-[10px] tracking-[0.04em] text-ink-4">
                            {inc.incident_uid}
                          </span>
                          {hasChain ? (
                            <span className="inline-flex h-[18px] shrink-0 items-center rounded-sm border border-[color-mix(in_srgb,var(--tj-cyan-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)] px-1 font-mono text-[9px] text-cyan-400">
                              已链
                            </span>
                          ) : (
                            <span className="inline-flex h-[18px] shrink-0 items-center rounded-sm border border-line-1 px-1 font-mono text-[9px] text-ink-4">
                              未链
                            </span>
                          )}
                          <span
                            className="inline-flex shrink-0 items-center gap-1 font-mono text-[10px] text-ink-4"
                            title="关联告警数"
                          >
                            <Bell size={9} aria-hidden />
                            {inc.alert_count ?? 0}
                          </span>
                        </div>
                      </button>
                    );
                  })}
                </div>
              )}
            </ScreenPanel>
          </div>

          {/* 中：摘要 + 阶段泳道 + 路径图 */}
        <div className="col-span-1 flex min-h-0 min-w-0 flex-col gap-3 md:col-span-2 xl:col-span-6">
            <ScreenPanel bodyClassName="px-4 py-2.5" className="shrink-0" data-testid="attack-chain-summary">
              <div className="flex items-center justify-between gap-4">
                <div className="min-w-0 flex-1">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <SeverityBadge severity={incident?.severity} size="sm" />
                    <h2
                      className="truncate font-display text-[19px] font-semibold leading-tight tracking-[0.04em] text-ink-1"
                      title={incidentTitle}
                    >
                      {incidentTitle}
                    </h2>
                    {incident ? (
                      <ScreenBadge tone={statusTone(incident.status)}>{incidentStatusLabel(incident.status)}</ScreenBadge>
                    ) : null}
                    {incident?.attack_type ? <ScreenBadge tone="violet">{incident.attack_type}</ScreenBadge> : null}
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-caption text-ink-3">
                    {incident ? (
                      <>
                        <span>
                          事件 <span className="font-mono text-ink-2">{incident.incident_uid}</span>
                        </span>
                        <span>
                          风险分{' '}
                          <span className="tj-nums font-mono text-ink-1">
                            {incident.risk_score != null ? Math.round(incident.risk_score) : noneLabel}
                          </span>
                        </span>
                        <span>
                          关联告警{' '}
                          <span className="tj-nums font-mono text-ink-1">{incident.alert_count ?? 0}</span>
                        </span>
                      </>
                    ) : null}
                    <span>
                      节点 <span className="tj-nums font-mono text-ink-1">{nodes.length}</span> · 边{' '}
                      <span className="tj-nums font-mono text-ink-1">{edges.length}</span>
                    </span>
                    <span>
                      置信度{' '}
                      <span className="tj-nums font-mono text-ink-1">
                        {chain?.confidence != null ? String(Math.round(chain.confidence * 100)) + '%' : noneLabel}
                      </span>
                    </span>
                    <span>
                      算法 <span className="font-mono text-ink-2">{chain?.algorithm ?? noneLabel}</span>
                    </span>
                    {chain?.generated_at ? (
                      <span>
                        生成 <span className="font-mono text-ink-2">{formatDateTime(chain.generated_at)}</span>
                      </span>
                    ) : null}
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  {mitreChips.map((m) => (
                    <span
                      key={m}
                      title={'MITRE ATT&CK：' + mitreAll.join(' / ')}
          className="inline-flex h-6 items-center rounded-sm border border-[color-mix(in_srgb,var(--tj-simulated)_38%,transparent)] bg-[color-mix(in_srgb,var(--tj-simulated)_10%,transparent)] px-1.5 font-mono text-[10px] text-simulated"
                    >
                      {truncateText(m, 14)}
                    </span>
                  ))}
                  {mitreAll.length > mitreChips.length ? (
                    <span
                      className="font-mono text-[10px] text-ink-4"
                      title={'MITRE ATT&CK：' + mitreAll.join(' / ')}
                    >
                      {'+' + String(mitreAll.length - mitreChips.length)}
                    </span>
                  ) : null}
                  {selectedId ? (
                    <Button
                      variant="secondary"
                      size="sm"
                      icon={<ExternalLink size={12} aria-hidden />}
                      onClick={() => navigate('/events/' + selectedId + '?tab=attack-chain')}
                      data-testid="attack-chain-open-event"
                    >
                      事件工作台
                    </Button>
                  ) : null}
                </div>
              </div>
            </ScreenPanel>

            <ScreenPanel
              className="shrink-0"
              title="Kill Chain 阶段泳道"
              eyebrow="PHASE LANE"
              subtitle={
                selectedPhase
                  ? '已筛选：' + phaseLabel(selectedPhase) + '（再次点击取消）'
                  : '命中 ' + String(activePhaseCount) + ' / ' + String(KILL_CHAIN_PHASES.length) + ' 阶段'
              }
              actions={
                selectedPhase ? (
                  <button
                    type="button"
                    onClick={() => setSelectedPhase(null)}
                    className="inline-flex h-6 items-center rounded-sm border border-line-1 px-2 text-caption text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                  >
                    清除筛选
                  </button>
                ) : null
              }
              data-testid="attack-chain-phase-lane"
            >
              {chainLoading ? (
                <ScreenSkeleton rows={2} className="py-2" />
              ) : (
                <div className="grid grid-cols-10 gap-1.5 px-3 pb-3 pt-1.5">
                  {KILL_CHAIN_PHASES.map((p, idx) => {
                    const count = phaseCounts[p.key] ?? 0;
                    const has = count > 0;
                    const active = selectedPhase === p.key;
                    return (
                      <button
                        key={p.key}
                        type="button"
                        disabled={!has}
                        aria-pressed={active}
                        onClick={() => togglePhase(p.key)}
                        title={
                          has
                            ? p.label + ' · ' + String(count) + ' 个节点（点击筛选路径图）'
                            : p.label + ' · 本链无节点'
                        }
                        data-testid={'attack-chain-phase-' + p.key}
                        style={{ '--ph': p.color } as CSSProperties}
                        className={cn(
                          'relative flex min-w-0 flex-col items-start gap-0.5 rounded-sm border px-2 py-1.5 text-left transition-colors focus-visible:outline-none',
                          has
                            ? 'border-[color-mix(in_srgb,var(--ph)_38%,transparent)] bg-[color-mix(in_srgb,var(--ph)_9%,transparent)] hover:bg-[color-mix(in_srgb,var(--ph)_16%,transparent)]'
                            : 'cursor-default border-line-1/70 bg-bg-2/40 opacity-50',
                          active &&
                            'border-[color:var(--ph)] bg-[color-mix(in_srgb,var(--ph)_18%,transparent)] shadow-[0_0_12px_-4px_var(--ph)]',
                        )}
                      >
                        <span className="flex w-full items-center justify-between font-mono text-[9px] tracking-[0.1em] text-ink-4">
                          <span>{String(idx + 1).padStart(2, '0')}</span>
                          <span
                            className={cn('h-1.5 w-1.5 rounded-full', has ? 'bg-[color:var(--ph)]' : 'bg-bg-4')}
                            aria-hidden
                          />
                        </span>
                        <span
                          className={cn(
                            'w-full truncate text-[11px] leading-tight',
                            active ? 'text-ink-1' : has ? 'text-ink-2' : 'text-ink-4',
                          )}
                        >
                          {p.label}
                        </span>
                        <span
                          className="tj-nums font-mono text-[15px] leading-none"
                          style={{ color: has ? p.color : undefined }}
                        >
                          {count}
                        </span>
                      </button>
                    );
                  })}
                </div>
              )}
            </ScreenPanel>

            <ScreenPanel
              className="flex-1"
              bodyClassName="flex min-h-0 flex-col"
              title="攻击路径图"
              eyebrow="ATTACK PATH"
              subtitle={
                selectedPhase
                  ? phaseLabel(selectedPhase) + ' · ' + String(phaseCounts[selectedPhase] ?? 0) + ' 个节点'
                  : '点击节点查看证据，点击上方阶段筛选 · 横向滚动浏览全部阶段'
              }
              actions={
                selectedPhase || selectedNodeKey ? (
                  <button
                    type="button"
                    onClick={resetFocus}
                    className="inline-flex h-6 items-center rounded-sm border border-line-1 px-2 text-caption text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                  >
                    重置聚焦
                  </button>
                ) : null
              }
              error={chainError}
              onRetry={() => void chainQ.refetch()}
              retrying={chainQ.isFetching}
              data-testid="attack-chain-graph-panel"
            >
              {chainLoading ? (
                <div className="flex h-full items-center justify-center">
                  <ScreenSkeleton rows={5} className="w-full max-w-[520px]" />
                </div>
              ) : nodes.length === 0 ? (
                <ScreenEmpty
                  className="h-full"
                  icon={<Workflow size={18} aria-hidden />}
                  title="该事件尚未生成攻击链"
                  description="事件需关联告警并重建攻击链后，才会在此呈现阶段泳道与节点路径。"
                  action={
                    selectedId ? (
                      <Button
                        variant="secondary"
                        size="sm"
                        icon={<ExternalLink size={12} aria-hidden />}
                        onClick={() => navigate('/events/' + selectedId + '?tab=attack-chain')}
                      >
                        在事件工作台打开
                      </Button>
                    ) : undefined
                  }
                />
              ) : (
                <GraphView
                  layout={layout}
                  edges={edges}
                  selectedNodeKey={selectedNodeKey}
                  selectedPhase={selectedPhase}
                  onSelectNode={handleNodeSelect}
                />
              )}
            </ScreenPanel>
          </div>

          {/* 右：节点证据 + 事件时间线 */}
        <div className="col-span-1 flex min-h-0 min-w-0 flex-col gap-3 xl:col-span-3">
            <ScreenPanel
              className="flex-[1.25]"
              bodyClassName="flex min-h-0 flex-col"
              title="节点证据"
              eyebrow="NODE EVIDENCE"
              subtitle={selectedNode ? phaseLabel(phaseKeyOf(selectedNode.phase)) : undefined}
              error={chainError}
              onRetry={() => void chainQ.refetch()}
              retrying={chainQ.isFetching}
              data-testid="attack-chain-evidence"
            >
              {chainLoading ? (
                <ScreenSkeleton rows={6} />
              ) : selectedNode ? (
                <div className="flex min-h-0 flex-1 flex-col">
                  <div className="shrink-0 border-b border-line-1/60 px-3 py-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div
                          className="truncate font-display text-[17px] font-semibold leading-tight text-ink-1"
                          title={selectedNode.label || selectedNode.node_key}
                        >
                          {selectedNode.label || selectedNode.node_key}
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          {(() => {
                            const pk = phaseKeyOf(selectedNode.phase);
                            const color = phaseColor(pk);
                            return (
                              <span
                                className="inline-flex h-5 items-center gap-1 rounded-sm border px-1.5 text-caption font-medium"
                                style={{
                                  borderColor: 'color-mix(in srgb, ' + color + ' 42%, transparent)',
                                  backgroundColor: 'color-mix(in srgb, ' + color + ' 13%, transparent)',
                                  color,
                                }}
                              >
                                <span
                                  className="h-1.5 w-1.5 rounded-full"
                                  style={{ background: color }}
                                  aria-hidden
                                />
                                {phaseLabel(pk)}
                              </span>
                            );
                          })()}
                          {selectedNode.is_inferred ? (
                            <ScreenBadge tone="violet" className="h-5 px-1.5 text-[10px]">
                              推断节点
                            </ScreenBadge>
                          ) : null}
                          {selectedNode.kind ? (
                            <ScreenBadge tone="muted" className="h-5 px-1.5 text-[10px]">
                              {selectedNode.kind}
                            </ScreenBadge>
                          ) : null}
                          {selectedNode.confidence != null ? (
                            <span className="font-mono text-[10px] text-ink-3" title="置信度">
                              {'置信度 ' + String(Math.round(selectedNode.confidence * 100)) + '%'}
                            </span>
                          ) : null}
                        </div>
                      </div>
                      <span
                        className="shrink-0 rounded-sm border border-line-1 bg-bg-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-3"
                        title="节点顺序"
                      >
                        {'#' + String((selectedNode.order_index ?? 0) + 1).padStart(2, '0')}
                      </span>
                    </div>
                    {selectedNode.confidence != null ? (
                      <div className="mt-2 h-1 overflow-hidden rounded-full bg-bg-4" aria-hidden>
                        <div
                          className="h-full rounded-full"
                          style={{
                            width: String(Math.max(0, Math.min(100, Math.round(selectedNode.confidence * 100)))) + '%',
                            background:
                              'linear-gradient(90deg, color-mix(in srgb, ' +
                              phaseColor(phaseKeyOf(selectedNode.phase)) +
                              ' 55%, transparent), ' +
                              phaseColor(phaseKeyOf(selectedNode.phase)) +
                              ')',
                          }}
                        />
                      </div>
                    ) : null}
                  </div>
                  <div className="tj-screen-scroll min-h-0 flex-1 space-y-3 overflow-y-auto px-3 py-2.5">
                    <NodeMitreMapping
                      mitre_tactic={selectedNode.mitre_tactic}
                      mitre_technique={selectedNode.mitre_technique}
                    />

                    <EvidenceSection title="关联对象">
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-caption">
                        {selectedRef.to ? (
                          <Link
                            to={selectedRef.to}
                            className="inline-flex items-center gap-1 font-mono text-cyan-400 hover:underline"
                          >
                            {selectedRef.label}
                            <ArrowUpRight size={11} aria-hidden />
                          </Link>
                        ) : selectedRef.label ? (
                          <span className="font-mono text-ink-2">{selectedRef.label}</span>
                        ) : (
                          <span className="text-ink-4">未关联对象</span>
                        )}
                        <span
                          className="inline-flex items-center gap-1 font-mono text-[11px] text-ink-3"
                          title="节点时间"
                        >
                          <Clock size={11} aria-hidden />
                          {selectedNode.timestamp ? formatDateTime(selectedNode.timestamp) : '时间未知'}
                        </span>
                      </div>
                      {selectedNode.node_key ? (
                        <div className="mt-1 break-all font-mono text-[10px] text-ink-4">
                          {'node_key: ' + selectedNode.node_key}
                        </div>
                      ) : null}
                    </EvidenceSection>

                    <EvidenceSection title={'证据字段（' + String(evidenceEntries.length) + '）'}>
                      {evidenceEntries.length > 0 ? (
                        <dl className="space-y-1 rounded-md border border-line-1/70 bg-bg-1/70 p-2">
                          {evidenceEntries.map(({ key, value }) => (
                            <div key={key} className="flex gap-2 text-caption leading-relaxed">
                              <dt className="w-[86px] shrink-0 break-all font-mono text-[10px] text-ink-4">
                                {key}
                              </dt>
                              <dd className="min-w-0 flex-1 break-all font-mono text-[11px] text-ink-2">
                                {value}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      ) : (
                        <div className="rounded-md border border-dashed border-line-1 px-2 py-2 text-caption text-ink-4">
                          该节点暂无结构化证据字段
                        </div>
                      )}
                    </EvidenceSection>

                    <EvidenceSection title={'路径关系（' + String(relatedEdges.length) + '）'}>
                      {relatedEdges.length > 0 ? (
                        <ul className="space-y-1.5">
                          {relatedEdges.map((edge, idx) => {
                            const out = edge.src_node_key === selectedNode.node_key;
                            const otherKey = out ? edge.dst_node_key : edge.src_node_key;
                            const other =
                              layout.byKey.get(otherKey)?.node ?? nodes.find((n) => n.node_key === otherKey);
                            const canJump = layout.byKey.has(otherKey);
                            return (
                              <li key={edge.id != null ? String(edge.id) : otherKey + '-' + String(idx)}>
                                <button
                                  type="button"
                                  disabled={!canJump}
                                  onClick={() => {
                                    if (canJump) setSelectedNodeKey(otherKey);
                                  }}
                                  className="flex w-full items-center gap-2 rounded-sm border border-line-1/70 bg-bg-1/50 px-2 py-1 text-left text-caption text-ink-2 transition-colors hover:border-[color-mix(in_srgb,var(--tj-cyan-500)_40%,transparent)] hover:text-ink-1 focus-visible:outline-none disabled:cursor-default disabled:opacity-60"
                                >
                                  <span className="shrink-0 font-mono text-[10px] text-cyan-400" aria-hidden>
                                    {out ? '→' : '←'}
                                  </span>
                                  <span className="min-w-0 flex-1 truncate">
                                    {other?.label || otherKey}
                                  </span>
                                  <span className="shrink-0 font-mono text-[10px] text-ink-4">
                                    {(edge.relation || edge.label || '关联') +
                                      (edge.confidence != null
                                        ? ' · ' + String(Math.round(edge.confidence * 100)) + '%'
                                        : '')}
                                  </span>
                                </button>
                              </li>
                            );
                          })}
                        </ul>
                      ) : (
                        <div className="text-caption text-ink-4">该节点没有相连的路径边</div>
                      )}
                    </EvidenceSection>
                  </div>
                </div>
              ) : (
                <ScreenEmpty
                  icon={<GitBranch size={18} aria-hidden />}
                  title={nodes.length === 0 ? '暂无可查看节点' : '选择一个节点查看证据'}
                  description={
                    nodes.length === 0
                      ? '攻击链生成后，节点证据、MITRE 映射与关联对象会显示在此。'
                      : '点击路径图中的节点，查看其证据字段与路径关系。'
                  }
                />
              )}
            </ScreenPanel>

            <ScreenPanel
              className="flex-1"
              bodyClassName="flex min-h-0 flex-col"
              title="事件时间线"
              eyebrow="TIMELINE"
              subtitle={
                timelineQ.data
                  ? '共 ' + String(timelineQ.data.total ?? timelineItems.length) + ' 条'
                  : undefined
              }
              actions={
                <button
                  type="button"
                  onClick={() => void timelineQ.refetch()}
                  aria-label="刷新时间线"
                  title="刷新时间线"
                  className="flex h-7 w-7 items-center justify-center rounded-sm border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                >
                  <RefreshCw size={12} className={cn(timelineQ.isFetching && 'animate-spin')} aria-hidden />
                </button>
              }
              error={timelineError}
              onRetry={() => void timelineQ.refetch()}
              retrying={timelineQ.isFetching}
              data-testid="attack-chain-timeline"
            >
              {timelineQ.isLoading && !timelineQ.data ? (
                <ScreenSkeleton rows={5} />
              ) : timelineItems.length === 0 ? (
                <ScreenEmpty
                  icon={<Clock size={18} aria-hidden />}
                  title="暂无时间线记录"
                  description="事件状态流转、告警关联与人工备注会记录在此。"
                />
              ) : (
                <ol className="tj-screen-scroll min-h-0 flex-1 space-y-2 overflow-y-auto px-3 py-2">
                  {timelineItems.map((item) => {
                    const time = item.event_time || item.created_at;
                    const tone = timelineToneColor(item.event_type);
                    return (
                      <li key={item.id} className="relative flex gap-2 pl-3">
                        <span
                          className="absolute left-0 top-[5px] h-1.5 w-1.5 rounded-full"
                          style={{ background: tone }}
                          aria-hidden
                        />
                        <span
                          className="absolute bottom-[-10px] left-[2.5px] top-[16px] w-px bg-line-1"
                          aria-hidden
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="min-w-0 flex-1 truncate text-small font-medium text-ink-1" title={item.title}>
                              {item.title}
                            </span>
                            <span
                              className="shrink-0 font-mono text-[10px] text-ink-4"
                              title={formatDateTime(time)}
                            >
                              {formatRelativeTime(time)}
                            </span>
                          </div>
                          {item.description ? (
                            <p className="mt-0.5 line-clamp-2 text-caption leading-relaxed text-ink-3">
                              {item.description}
                            </p>
                          ) : null}
                          <div className="mt-0.5 flex items-center gap-1.5 font-mono text-[10px] text-ink-4">
                            {item.event_type ? <span>{item.event_type}</span> : null}
                            {item.actor ? <span className="truncate">· {item.actor}</span> : null}
                            <span className="ml-auto shrink-0">{formatDateTime(time)}</span>
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ol>
              )}
            </ScreenPanel>
          </div>
        </div>
      )}
    </div>
  );
}
