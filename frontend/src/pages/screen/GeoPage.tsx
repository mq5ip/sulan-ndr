import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, Globe2, Map as MapIcon, Pause, Play, Radio, RefreshCw, Search, X } from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import { Button } from '@/components/ui/Button';
import { SeverityBadge } from '@/components/domain/SeverityBadge';
import { cn } from '@/lib/cn';
import { formatBytes, formatDateTime, formatNumber } from '@/lib/format';
import { useIsReleaseEdition } from '@/lib/edition';
import type { GeoArc, GeoPoint, GeoResponse, ScreenWindow } from '@/types/screen';
import { ScreenBadge, ScreenEmpty, ScreenError, ScreenHeader, ScreenPanel, ScreenSkeleton, ScreenWindowSwitch } from './components/ScreenUI';
import { BackendFreshness } from './components/BackendFreshness';
import { backendFreshnessState, deriveBackendFreshness, formatFreshnessAge } from './backendFreshness';
import { matchesNarrowViewport, useNarrowViewport } from './useNarrowViewport';
import { usePrefersReducedMotion, useScreenWindow } from './hooks';
import { ViewportControls } from './components/ViewportControls';
import { screenQueryRefetchInterval, screenWindowRange } from './realtime';
import { resolveGeoState } from './geoState';
import { countryNameZh } from './countryZh';
import { THREAT_META, normalizeThreatLevel, truncateText, type ThreatTone } from './utils';
import { arcThreatColor, arcTone, sortArcsByThreat } from './geoArcs';
import { useWsEvent } from '@/realtime/hooks';
import { SCREEN_LIVE_EVENT_TYPES } from './hooks';
import { GeoAttackDetail } from './GeoAttackDetail';
import { WORLD_LAND_PATH, WORLD_GRATICULE, WORLD_VIEW_W, WORLD_VIEW_H } from './worldMap';
import {
  FLAT_VIEW_W, FLAT_VIEW_H, FLAT_MIN_ZOOM, FLAT_MAX_ZOOM, FLAT_ZOOM_STEP,
  type FlatCamera, INITIAL_FLAT_CAMERA, resetFlatCamera, isFlatCameraDefault,
  panFlatCamera, zoomFlatCamera, flatWheelZoomFactor, focusFlatLocation,
  projectFlatPoint, buildFlatArc, flatCameraTransform,
} from './geoFlat';
import {
  GLOBE_VIEW_W, GLOBE_VIEW_H, GLOBE_CX, GLOBE_CY, GLOBE_RADIUS, GLOBE_MIN_ZOOM, GLOBE_MAX_ZOOM,
  GLOBE_ZOOM_STEP, GLOBE_PAN_LIMIT_X, GLOBE_PAN_LIMIT_Y,
  type GlobeCamera, INITIAL_GLOBE_CAMERA, resetGlobeCamera, isGlobeCameraDefault, rotateGlobeCamera,
  panGlobeCamera, zoomGlobeCamera, globeWheelZoomFactor, focusGlobeLocation, projectGlobePoint,
  buildGlobeLandPath, buildGlobeArc, buildGlobeGraticule, advanceGlobeRotation,
} from './geoGlobe';

const MAX_DRAW_ARCS = 28;
const MIN_GEO_REFRESH_MS = 10_000;

function finiteCoord(lat: unknown, lng: unknown): boolean {
  return typeof lat === 'number' && typeof lng === 'number' && Number.isFinite(lat) && Number.isFinite(lng) && Math.abs(lat) <= 90 && Math.abs(lng) <= 180;
}
function isInternalPoint(p: GeoPoint): boolean {
  return Boolean(p.is_internal) || (p.country_code ?? '').toUpperCase() === 'LAN';
}
function hasPointCoords(p: GeoPoint): boolean { return finiteCoord(p.latitude, p.longitude); }
function isMappablePoint(p: GeoPoint): boolean { return !isInternalPoint(p) && hasPointCoords(p); }
function hasArcCoords(a: GeoArc): boolean { return finiteCoord(a.src_latitude, a.src_longitude) && finiteCoord(a.dst_latitude, a.dst_longitude); }
function pointTone(p: GeoPoint): ThreatTone { return normalizeThreatLevel(p.threat_level); }
function ccLabel(code?: string | null): string {
  const c = (code ?? '').trim().toUpperCase();
  return c && c !== 'XX' && c !== 'LAN' ? c : '??';
}
interface DisplayArc { key: string; arc: GeoArc; color: string; tone: ThreatTone }
function arcKey(a: GeoArc, idx: number): string { return a.src_ip + '->' + a.dst_ip + '#' + idx; }

/** 展示层国家名：优先 ISO 代码中文映射，其次 GeoIP 原始 country_name，最后代码本身。 */
export function displayCountryName(code?: string | null, fallback?: string | null): string {
  const c = ccLabel(code);
  if (c === '??') return '未知';
  return countryNameZh(c) ?? fallback ?? c;
}
export function selectedLocationText(p: GeoPoint): string {
  if (isInternalPoint(p)) return '内部网络（不参与地理落点）';
  const country = countryNameZh(p.country_code) ?? p.country_name;
  if (!country || ccLabel(p.country_code) === '??') return '未知（GeoIP 未命中）';
  // 城市名保持 GeoIP 原文，不做翻译。
  return p.city ? country + ' · ' + p.city : country;
}

export type GeoView = 'globe' | 'flat';
/** URL 视角参数只接受 flat；缺省/globe/非法值均回落 3D 地球。 */
export function normalizeGeoView(raw?: string | null): GeoView { return raw === 'flat' ? 'flat' : 'globe'; }

const GEO_NESTED_INTERACTION_SELECTOR = '[data-geo-marker],[data-geo-interactive],[data-zoom-pan-ignore]';
// 地图根节点带 data-zoom-pan-ignore 供外层 ScreenLayout 跳过整屏缩放；手势命中必须排除根节点自身，
// 只忽略其内部真正带交互/覆盖层标记的节点，否则从 SVG 冒泡上来的背景拖拽会被根节点吞掉。
function isNestedGeoInteractionTarget(target: Element | null, current: Element): boolean {
  if (!target || target === current || typeof target.closest !== 'function') return false;
  const hit = target.closest(GEO_NESTED_INTERACTION_SELECTOR);
  return hit !== null && hit !== current;
}

interface GestureState { pointerId: number; mode: 'rotate' | 'pan'; startX: number; startY: number; lastX: number; lastY: number }

export default function GeoPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [win, setWin] = useScreenWindow('realtime');
  const [sp, setSp] = useSearchParams();
  const view = normalizeGeoView(sp.get('view'));
  const isFlat = view === 'flat';
  // 视角只写 URL（未给或非法值回退 3D 地球；显式选择会写入 view）；不改变 geo 查询 key，切换不会重复请求。
  const setView = useCallback((next: GeoView) => {
    setSp((prev) => {
      const n = new URLSearchParams(prev);
      n.set('view', next);
      return n;
    }, { replace: true });
  }, [setSp]);
  const reduced = usePrefersReducedMotion();
  const geoKey = useMemo(() => ['screen', 'geo', win] as const, [win]);
  const lastRequestRef = useRef(0);
  const geoQ = useQuery({
    queryKey: geoKey,
    queryFn: ({ signal }) => {
      lastRequestRef.current = Date.now();
      return dashboardsApi.geo(win, signal);
    },
    staleTime: win === 'realtime' ? 6_000 : 12_000,
    placeholderData: (prev) => (prev && prev.window === win ? prev : undefined),
    // 3~4 秒轮询叠加每秒 stats.tick、15 秒软刷新与重连全量失效，31 秒可打出 9 次重查询。这里只保留一条低速轮询。
    refetchInterval: (query) => {
      const base = screenQueryRefetchInterval(win, query);
      return base === false ? false : Math.max(base, MIN_GEO_REFRESH_MS);
    },
  });

  // 窄屏默认收起会覆盖球面的实时流与浮动卡片；桌面 (>=1280) 保持原布局。相机独立，不随折叠变化。
  const narrowViewport = useNarrowViewport();
  const [streamExpanded, setStreamExpanded] = useState<boolean>(() => !matchesNarrowViewport());
  const [focusExpanded, setFocusExpanded] = useState(false);
  const [pointExpanded, setPointExpanded] = useState(false);
  useEffect(() => {
    setStreamExpanded(!narrowViewport);
    setFocusExpanded(false);
    setPointExpanded(false);
  }, [narrowViewport]);
  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [pinnedArcKey, setPinnedArcKey] = useState<string | null>(null);
  const [detailArcKey, setDetailArcKey] = useState<string | null>(null);
  useEffect(() => {
    if (narrowViewport) setPointExpanded(Boolean(selectedIp));
  }, [selectedIp, narrowViewport]);
  const [cycle, setCycle] = useState(0);
  const [autoCycle, setAutoCycle] = useState(true);
  const [camera, setCamera] = useState<GlobeCamera>(() => ({ ...INITIAL_GLOBE_CAMERA }));
  const [flatCamera, setFlatCamera] = useState<FlatCamera>(() => ({ ...INITIAL_FLAT_CAMERA }));
  const [dragging, setDragging] = useState<'rotate' | 'pan' | null>(null);
  // 3D 地球自动旋转：默认开启，交互/聚焦/查看详情时自动暂停，空闲后恢复；减少动效或平面视角下不旋转。
  const [autoRotate, setAutoRotate] = useState(true);
  const [hoveringMap, setHoveringMap] = useState(false);
  const [fxTick, setFxTick] = useState(0);
  const interactionLockUntilRef = useRef(0);
  const spinGateRef = useRef(false);
  const markInteraction = useCallback((ms = 8000) => {
    interactionLockUntilRef.current = Date.now() + ms;
  }, []);
  const mapRef = useRef<HTMLDivElement | null>(null);
  const gestureRef = useRef<GestureState | null>(null);
  const suppressClickRef = useRef(false);

  // WS 只对当前窗口的查询做低速合并刷新：同一时间最多一个定时器，两次请求至少间隔 10 秒；历史窗口不失效。
  const wsPendingRef = useRef(false);
  const wsTimerRef = useRef<number | null>(null);
  const winRef = useRef(win); winRef.current = win;
  const keyRef = useRef(geoKey); keyRef.current = geoKey;
  const onLiveEvent = useCallback(() => {
    if (winRef.current !== 'realtime' || wsPendingRef.current) return;
    wsPendingRef.current = true;
    const wait = Math.max(0, MIN_GEO_REFRESH_MS - (Date.now() - lastRequestRef.current));
    wsTimerRef.current = window.setTimeout(() => {
      wsTimerRef.current = null;
      wsPendingRef.current = false;
      if (winRef.current !== 'realtime') return;
      const state = qc.getQueryState(keyRef.current);
      if (state?.fetchStatus === 'fetching') return; // 轮询 / 手动刷新正在进行：不取消、不叠加，等下一次调度。
      if (Date.now() - lastRequestRef.current < MIN_GEO_REFRESH_MS - 100) return;
      lastRequestRef.current = Date.now();
      void qc.invalidateQueries({ queryKey: keyRef.current, exact: true, refetchType: 'active' });
    }, wait);
  }, [qc]);
  useWsEvent(SCREEN_LIVE_EVENT_TYPES, onLiveEvent);

  // 切换时间窗：清空旧窗口选择、锁定、详情与视角。同一窗口刷新数据时保留相机、选择与轮播状态。
  useEffect(() => {
    setSelectedIp(null);
    setPinnedArcKey(null);
    setDetailArcKey(null);
    setCycle(0);
    setAutoCycle(true);
    setCamera(resetGlobeCamera());
    setFlatCamera(resetFlatCamera());
    gestureRef.current = null;
    setDragging(null);
    lastRequestRef.current = 0;
    if (wsTimerRef.current !== null) { window.clearTimeout(wsTimerRef.current); wsTimerRef.current = null; }
    wsPendingRef.current = false;
    return () => {
      if (wsTimerRef.current !== null) { window.clearTimeout(wsTimerRef.current); wsTimerRef.current = null; }
      wsPendingRef.current = false;
    };
  }, [win]);
  // 切换视角只清理未完成的拖拽，不重置任一视角的相机/选择/轮播状态。
  useEffect(() => {
    gestureRef.current = null;
    setDragging(null);
  }, [view]);

  // 自动旋转是否具备条件：3D 视角、未减少动效、未拖拽、无选中/详情、缩放 < 1.5 且不在交互锁定期内。
  const spinEligible = !isFlat && !reduced && autoRotate && dragging === null && camera.zoom < 1.5
    && !selectedIp && !pinnedArcKey && !detailArcKey && !hoveringMap;
  spinGateRef.current = spinEligible && Date.now() >= interactionLockUntilRef.current;
  useEffect(() => {
    if (reduced || isFlat || !autoRotate) return undefined;
    if (typeof window.requestAnimationFrame !== 'function') return undefined;
    let raf = 0;
    let last = 0;
    let startedAt = 0;
    let alive = true;
    const tick = (ts: number) => {
      if (!alive) return;
      if (!startedAt) startedAt = ts;
      if (Date.now() < interactionLockUntilRef.current || ts - startedAt < 1500) {
        last = ts;
        raf = window.requestAnimationFrame(tick);
        return;
      }
      if (spinGateRef.current && last > 0) {
        const dt = Math.min(0.1, Math.max(0, (ts - last) / 1000));
        if (dt > 0) setCamera((c) => advanceGlobeRotation(c, dt, 4.5));
      }
      last = ts;
      raf = window.requestAnimationFrame(tick);
    };
    raf = window.requestAnimationFrame(tick);
    return () => {
      alive = false;
      window.cancelAnimationFrame(raf);
    };
  }, [reduced, isFlat, autoRotate]);

  const data: GeoResponse | undefined = geoQ.data;
  const points = useMemo(() => data?.points ?? [], [data]);
  const countries = useMemo(() => data?.countries ?? [], [data]);
  const geoSource = data?.geo_source ?? 'none';
  const geoip = data?.geoip;
  const publicPointCount = points.reduce((n, p) => n + (isInternalPoint(p) ? 0 : 1), 0);
  const { geoipAvailable, geoipMissing, noTraffic, noPublicTraffic, partiallyUnmatched, computing } = resolveGeoState(data, publicPointCount);
  const backendDegraded = Boolean(data?.degraded);
  const mapPoints = useMemo(() => points.filter(isMappablePoint).sort((a, b) => b.flows - a.flows || a.ip.localeCompare(b.ip)), [points]);
  const unknownPoints = useMemo(() => points.filter((p) => !isInternalPoint(p) && !hasPointCoords(p)).sort((a, b) => b.flows - a.flows || a.ip.localeCompare(b.ip)), [points]);
  const internalCount = useMemo(() => {
    const fromAssets = data?.internal_assets?.total;
    const fromPoints = points.filter(isInternalPoint).length;
    return Math.max(Number(fromAssets ?? 0) || 0, fromPoints);
  }, [data, points]);
  const pointByIp = useMemo(() => { const m = new Map<string, GeoPoint>(); for (const p of points) m.set(p.ip, p); return m; }, [points]);
  const countryNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of countries) { const code = ccLabel(c.country_code); if (code !== '??' && c.country_name) m.set(code, c.country_name); }
    for (const p of points) { const code = ccLabel(p.country_code); if (code !== '??' && p.country_name && p.country_name !== '未知' && !m.has(code)) m.set(code, p.country_name); }
    return m;
  }, [countries, points]);
  const countryName = (code?: string | null): string => displayCountryName(code, countryNames.get(ccLabel(code)) ?? null);

  const arcs = useMemo<DisplayArc[]>(() => {
    const mapped = (data?.arcs ?? []).filter(hasArcCoords).map((arc, idx) => ({ key: arcKey(arc, idx), arc, color: arcThreatColor(arc), tone: arcTone(arc) }));
    return sortArcsByThreat(mapped).slice(0, MAX_DRAW_ARCS);
  }, [data]);
  const threatArcCount = useMemo(() => arcs.filter((a) => a.tone !== 'normal').length, [arcs]);
  const focusPool = useMemo(() => { const threats = arcs.filter((a) => a.tone !== 'normal'); return threats.length > 0 ? threats : arcs; }, [arcs]);
  useEffect(() => {
    if (reduced || arcs.length <= 1 || !autoCycle) return undefined;
    const timer = window.setInterval(() => setCycle((c) => c + 1), 2800);
    return () => window.clearInterval(timer);
  }, [reduced, arcs.length, autoCycle]);
  const focusKey = useMemo(() => {
    if (focusPool.length === 0) return null;
    if (pinnedArcKey && arcs.some((a) => a.key === pinnedArcKey)) return pinnedArcKey;
    return focusPool[cycle % focusPool.length].key;
  }, [focusPool, arcs, cycle, pinnedArcKey]);
  const focusArc = useMemo(() => arcs.find((a) => a.key === focusKey) ?? null, [arcs, focusKey]);
  const renderArcs = useMemo(() => {
    if (!focusKey) return arcs;
    const others = arcs.filter((a) => a.key !== focusKey);
    const focus = arcs.find((a) => a.key === focusKey);
    return focus ? [...others, focus] : arcs;
  }, [arcs, focusKey]);
  const selectedPoint = selectedIp ? pointByIp.get(selectedIp) ?? null : null;
  const detailArc = detailArcKey ? arcs.find((a) => a.key === detailArcKey) ?? null : null;
  const selectedLocation = selectedPoint ? selectedLocationText(selectedPoint) : null;

  const countryLabels = useMemo(() => {
    const byCode = new Map<string, GeoPoint[]>();
    for (const p of mapPoints) { const code = ccLabel(p.country_code); if (code === '??') continue; const list = byCode.get(code); if (list) list.push(p); else byCode.set(code, [p]); }
    return Array.from(byCode.entries()).map(([code, list]) => {
      const top = [...list].sort((a, b) => b.flows - a.flows)[0];
      return { code, point: top, flows: list.reduce((sum, p) => sum + p.flows, 0) };
    }).sort((a, b) => b.flows - a.flows).slice(0, 8);
  }, [mapPoints]);
  const firstPointByCountry = useMemo(() => {
    const m = new Map<string, GeoPoint>();
    for (const p of mapPoints) { const code = ccLabel(p.country_code); if (code === '??') continue; const cur = m.get(code); if (!cur || p.flows > cur.flows) m.set(code, p); }
    return m;
  }, [mapPoints]);

  const togglePinnedArc = (key: string) => setPinnedArcKey((prev) => (prev === key ? null : key));
  const openAttackDetail = useCallback((key: string) => {
    markInteraction(0);
    setPinnedArcKey(key);
    setDetailArcKey(key);
    setAutoCycle(false);
    const found = arcs.find((a) => a.key === key);
    if (found) {
      const midLon = ((found.arc.src_longitude as number) + (found.arc.dst_longitude as number)) / 2;
      const midLat = ((found.arc.src_latitude as number) + (found.arc.dst_latitude as number)) / 2;
      if (isFlat) setFlatCamera((c) => focusFlatLocation(c, midLon, midLat));
      else setCamera((c) => focusGlobeLocation(c, midLon, midLat));
    }
  }, [arcs, isFlat, markInteraction]);
  // 动态攻击特效心跳：非减少动效时以约 25fps 推进飞线/脉冲，用于实时显示动态攻击流；减少动效时完全静态。
  useEffect(() => {
    if (reduced) return undefined;
    const timer = window.setInterval(() => setFxTick((n) => (n + 1) % 60000), 40);
    return () => window.clearInterval(timer);
  }, [reduced]);
  const fxSeconds = fxTick / 25;

  const stopAutoCycle = useCallback(() => setAutoCycle(false), []);

  // ---- 双视角相机手势：3D 地球旋转/平移，平面地图只平移；共享缩放与复位入口 ----
  const zoomIn = () => {
    markInteraction();
    stopAutoCycle();
    if (isFlat) setFlatCamera((c) => zoomFlatCamera(c, FLAT_ZOOM_STEP));
    else setCamera((c) => zoomGlobeCamera(c, GLOBE_ZOOM_STEP));
  };
  const zoomOut = () => {
    markInteraction();
    stopAutoCycle();
    if (isFlat) setFlatCamera((c) => zoomFlatCamera(c, 1 / FLAT_ZOOM_STEP));
    else setCamera((c) => zoomGlobeCamera(c, 1 / GLOBE_ZOOM_STEP));
  };
  const reset = () => {
    markInteraction();
    stopAutoCycle();
    if (isFlat) setFlatCamera(resetFlatCamera());
    else setCamera(resetGlobeCamera());
  };
  const handleKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    markInteraction();
    const target = e.target as HTMLElement | null;
    if (target && typeof target.closest === 'function' && target.closest('button,a,input,textarea,select,[contenteditable=true]')) return;
    let handled = true;
    if (e.key === '+' || e.key === '=') zoomIn();
    else if (e.key === '-' || e.key === '_') zoomOut();
    else if (e.key === '0' || e.key === 'Escape') reset();
    else if (e.key === 'ArrowLeft') {
      stopAutoCycle();
      if (isFlat) setFlatCamera((c) => panFlatCamera(c, e.shiftKey ? -72 : -36, 0));
      else setCamera((c) => e.shiftKey ? panGlobeCamera(c, -36, 0) : rotateGlobeCamera(c, -36, 0));
    } else if (e.key === 'ArrowRight') {
      stopAutoCycle();
      if (isFlat) setFlatCamera((c) => panFlatCamera(c, e.shiftKey ? 72 : 36, 0));
      else setCamera((c) => e.shiftKey ? panGlobeCamera(c, 36, 0) : rotateGlobeCamera(c, 36, 0));
    } else if (e.key === 'ArrowUp') {
      stopAutoCycle();
      if (isFlat) setFlatCamera((c) => panFlatCamera(c, 0, e.shiftKey ? -72 : -36));
      else setCamera((c) => e.shiftKey ? panGlobeCamera(c, 0, -36) : rotateGlobeCamera(c, 0, -24));
    } else if (e.key === 'ArrowDown') {
      stopAutoCycle();
      if (isFlat) setFlatCamera((c) => panFlatCamera(c, 0, e.shiftKey ? 72 : 36));
      else setCamera((c) => e.shiftKey ? panGlobeCamera(c, 0, 36) : rotateGlobeCamera(c, 0, 24));
    }
    else handled = false;
    if (handled) e.preventDefault();
  };
  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 && e.button !== 2) return;
    const target = e.target as Element | null;
    if (isNestedGeoInteractionTarget(target, e.currentTarget)) return;
    const mode = isFlat || e.button === 2 || e.shiftKey ? 'pan' : 'rotate';
    markInteraction();
    gestureRef.current = { pointerId: e.pointerId, mode, startX: e.clientX, startY: e.clientY, lastX: e.clientX, lastY: e.clientY };
    suppressClickRef.current = false;
    setDragging(mode);
    stopAutoCycle();
    try { e.currentTarget.setPointerCapture?.(e.pointerId); } catch { /* 合成事件或不支持 pointer capture 的环境 */ }
  };
  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const g = gestureRef.current;
    if (!g || g.pointerId !== e.pointerId) return;
    if (Math.hypot(e.clientX - g.startX, e.clientY - g.startY) < 3) return;
    const dx = e.clientX - g.lastX, dy = e.clientY - g.lastY;
    if (dx === 0 && dy === 0) return;
    g.lastX = e.clientX; g.lastY = e.clientY;
    suppressClickRef.current = true;
    if (g.mode === 'rotate') setCamera((c) => rotateGlobeCamera(c, dx, dy));
    else if (isFlat) setFlatCamera((c) => panFlatCamera(c, dx, dy));
    else setCamera((c) => panGlobeCamera(c, dx, dy));
  };
  const finishPointer = (e: ReactPointerEvent<HTMLDivElement>) => {
    const g = gestureRef.current;
    if (!g || g.pointerId !== e.pointerId) return;
    gestureRef.current = null;
    setDragging(null);
    try { e.currentTarget.releasePointerCapture?.(e.pointerId); } catch { /* 已自动释放 */ }
  };

  const loading = geoQ.isLoading && !data;
  const error = geoQ.isError && !data ? (geoQ.error instanceof Error ? geoQ.error.message : '地理态势数据加载失败') : null;
  const staleError = geoQ.isError && data ? (geoQ.error instanceof Error ? geoQ.error.message : '刷新失败') : null;

  // 原生非 passive 监听，仅在当前视角地图内缩放（3D/平面均支持滚轮、Ctrl+滚轮）；不触发 ScreenLayout 的整屏缩放（根节点 data-zoom-pan-ignore）。
  useEffect(() => {
    const el = mapRef.current;
    if (!el) return undefined;
    const onWheel = (e: WheelEvent) => {
      e.preventDefault();
      e.stopPropagation();
      if (!e.deltaY) return;
      markInteraction();
      stopAutoCycle();
      if (isFlat) setFlatCamera((c) => zoomFlatCamera(c, flatWheelZoomFactor(e.deltaY)));
      else setCamera((c) => zoomGlobeCamera(c, globeWheelZoomFactor(e.deltaY)));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [loading, error, stopAutoCycle, isFlat, markInteraction]);

  const isReleaseEdition = useIsReleaseEdition();
  const rawDemoSource = geoSource === 'demo_seed';
  const isDemo = !isReleaseEdition && rawDemoSource;
  const datasetLabel = geoip?.source === 'upgrade' ? 'GeoIP 升级数据集' : 'GeoIP 内置库';
  const sourceLabel = isDemo ? '演示数据' : (isReleaseEdition && rawDemoSource) ? '内置地理库' : geoSource === 'db' ? 'GeoIP 数据库' : geoipAvailable ? datasetLabel : '未配置 GeoIP';
  const sourceTone: 'gold' | 'cyan' = isDemo || geoipMissing ? 'gold' : 'cyan';

  const notes: { tone: 'gold' | 'danger' | 'cyan'; text: string; testId?: string }[] = [];
  if (data) {
    if (computing) {
      // computing=true 的响应是后台重建中的占位快照：不得把占位零值说成「当前时间窗没有流量」。
      notes.push({ tone: 'gold', testId: 'geo-computing-note', text: '数据重建中（computing=true）：后端正在重建地理态势快照，当前响应可能只是占位数据，不能据此判断当前时间窗没有流量；重建完成后将自动更新落点与弧线。' });
    } else {
      if (isDemo) notes.push({ tone: 'gold', testId: 'geo-demo-note', text: '演示数据：当前地图落点与归属来自内置演示 GeoIP 数据集（demo_seed），用于展示地理态势效果，不代表真实 IP 归属。' });
      else if (geoipMissing) notes.push({ tone: 'gold', testId: 'geo-none-note', text: 'GeoIP 缺失：未命中 GeoIP 数据库的公网 IP 归属显示为「未知」，不在地图上落点；内网资产不参与地理落点。' });
      else if (noTraffic) notes.push({ tone: 'gold', testId: 'geo-no-traffic-note', text: `GeoIP 数据集已生效（${geoip?.source === 'upgrade' ? '升级数据集' : '内置离线库'}${geoip?.version ? ' ' + geoip.version : ''}${geoip?.record_count ? '，' + formatNumber(geoip.record_count) + ' 条记录' : ''}）；当前时间窗内暂无流量，因此没有地图落点。捕获到流量后将自动落点，也可切换时间窗查看历史流量。` });
      else if (noPublicTraffic) notes.push({ tone: 'gold', testId: 'geo-no-public-note', text: 'GeoIP 数据集已生效；当前时间窗内仅有内网流量，没有公网 IP 可绘制地理落点，内网资产不参与地理落点。' });
      if (backendDegraded) notes.push({ tone: 'gold', testId: partiallyUnmatched ? 'geo-degraded-note' : 'geo-backend-degraded-note', text: partiallyUnmatched ? `后端标记降级（degraded=true）${typeof data?.unmatched_public === 'number' && data.unmatched_public > 0 ? `，${formatNumber(data.unmatched_public)} 个公网 IP 未命中 GeoIP 数据库` : ''}：定位数据不完整，未定位公网 IP 已归入「未知位置」。` : '后端标记 degraded=true：当前地理快照处于降级状态，请结合数据源与未定位公网 IP 判断。' });
      else if (partiallyUnmatched) notes.push({ tone: 'gold', testId: 'geo-degraded-note', text: '定位数据不完整：部分公网 IP 未命中 GeoIP 数据库，已归入「未知位置」。' });
    }
  }
  const hasMapData = mapPoints.length > 0 || arcs.length > 0;
  const emptyMapTitle = computing ? '数据重建中' : geoipMissing ? 'GeoIP 缺失，暂无地图落点' : noTraffic ? '当前时间窗暂无流量' : noPublicTraffic ? '当前时间窗暂无公网流量' : '暂无可定位的地理数据';
  const emptyMapDesc = computing ? '后端正在重建地理态势快照（computing=true），当前响应只是占位结果，不代表当前时间窗没有流量。重建完成后落点与弧线将自动更新，无需刷新页面。' : geoipMissing ? '未配置 GeoIP 数据库，公网 IP 归属显示为未知；内网资产不参与地理落点。可在「系统管理 → 系统设置 → GeoIP 管理」补充数据后重试。' : noTraffic ? `GeoIP 数据集已生效${geoip?.version ? '（版本 ' + geoip.version + '）' : ''}，但当前时间窗内没有采集到流量，暂无可绘制的地理落点。可切换时间窗查看历史流量；若实时窗口一直没有流量，请检查采集链路与网卡收包状态。` : noPublicTraffic ? 'GeoIP 数据集已生效；当前时间窗内只有内网流量，内网资产不参与地理落点。出现公网流量后将自动落点。' : '当前时间窗内没有位于公网且已定位的流量。内网资产与未定位公网 IP 不绘制在地图上，可在右侧「未知位置」查看。';

  const activeZoom = isFlat ? flatCamera.zoom : camera.zoom;
  const percent = Math.round(activeZoom * 100);
  const isDefault = isFlat ? isFlatCameraDefault(flatCamera) : isGlobeCameraDefault(camera);
  const canZoomIn = activeZoom < (isFlat ? FLAT_MAX_ZOOM : GLOBE_MAX_ZOOM) - 0.001;
  const canZoomOut = activeZoom > (isFlat ? FLAT_MIN_ZOOM : GLOBE_MIN_ZOOM) + 0.001;
  const landPath = useMemo(() => isFlat ? '' : buildGlobeLandPath(camera), [camera, isFlat]);
  const graticule = useMemo(() => isFlat ? [] : buildGlobeGraticule(camera), [camera, isFlat]);
  const projectedPoints = useMemo(() => mapPoints
    .map((p) => ({ p, pos: isFlat
      ? projectFlatPoint(p.longitude as number, p.latitude as number, flatCamera)
      : projectGlobePoint(p.longitude as number, p.latitude as number, camera) }))
    .filter((x) => x.pos.visible), [mapPoints, camera, flatCamera, isFlat]);
  const renderedArcs = useMemo(() => renderArcs.map((item) => ({ ...item, geometry: isFlat
    ? buildFlatArc(item.arc.src_latitude as number, item.arc.src_longitude as number, item.arc.dst_latitude as number, item.arc.dst_longitude as number, flatCamera)
    : buildGlobeArc(item.arc.src_latitude as number, item.arc.src_longitude as number, item.arc.dst_latitude as number, item.arc.dst_longitude as number, camera) })).filter((x) => x.geometry.visible), [renderArcs, camera, flatCamera, isFlat]);
  const stars = useMemo(() => Array.from({ length: 46 }, (_, i) => ({ x: (i * 137.5) % 760, y: (i * 71.3 + 13) % 600, r: 0.35 + (i % 3) * 0.25, o: 0.12 + (i % 5) * 0.045 })), []);
  const footerFreshness = deriveBackendFreshness(data ? [data] : [], Date.now());
  const footerFreshnessState = footerFreshness ? backendFreshnessState(footerFreshness) : null;
  const footerFreshnessLabel = footerFreshnessState === 'stale' ? '数据陈旧 · 后台重建中' : footerFreshnessState === 'computing' ? '数据重建中' : footerFreshness?.degraded ? '降级数据' : footerFreshnessState === 'fresh' ? '新快照' : null;
  const showFocusCard = Boolean(focusArc) && (!narrowViewport || focusExpanded);
  const showPointCard = Boolean(selectedPoint) && (!narrowViewport || pointExpanded);

  return (
    <div className="tj-geo-page flex h-full min-h-0 flex-col gap-3 overflow-y-auto xl:overflow-hidden" data-testid="geo-page">
      <ScreenHeader
        eyebrow="SCREEN · 03 / GEO"
        title="地理态势"
        description={isFlat ? '平面世界地图：同一份 GeoIP 威胁数据用离线等距圆柱投影绘制陆地、经纬网、落点与定向攻击弧线；拖拽平移、滚轮缩放、按国家或弧线定位，详情、实时流、排行与暂停/时间窗和 3D 地球完全联动。' : '3D 动态地球：离线球面投影呈现威胁落点与大圆攻击弧线，箭头与飞线粒子标明攻击方向，粗细代表会话规模；可旋转、缩放、平移或按国家定位。也可切换到平面世界地图，两种视角共享同一份数据与详情；恶意（红）、可疑（金）优先，正常流量淡色显示，GeoIP 缺失与演示数据明确标注。'}
      >
        <ScreenBadge tone={sourceTone} dot title="地理数据来源">{sourceLabel}</ScreenBadge>
        <BackendFreshness sources={[data]} fallbackUpdatedAt={geoQ.dataUpdatedAt || null} isError={geoQ.isError} loading={loading} />
        <ScreenWindowSwitch value={win} onChange={(w: ScreenWindow) => setWin(w)} />
        <button type="button" onClick={() => void geoQ.refetch()} disabled={geoQ.isFetching} className="flex h-8 w-8 items-center justify-center rounded-md border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none disabled:cursor-not-allowed disabled:text-ink-3" aria-label="刷新地理态势数据" title="刷新地理态势数据"><RefreshCw size={14} className={cn(geoQ.isFetching && 'animate-spin')} aria-hidden /></button>
      </ScreenHeader>

      <div className="tj-screen-grid tj-geo-layout-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12">
        <ScreenPanel
          title="全球攻击态势"
          eyebrow={isFlat ? 'GLOBAL THREAT MAP · FLAT' : 'GLOBAL THREAT MAP · 3D'}
          subtitle={loading ? undefined : `${formatNumber(mapPoints.length)} 个落点 · ${formatNumber(arcs.length)} 条弧线（攻击/可疑 ${formatNumber(threatArcCount)}）`}
          tone={isDemo ? 'gold' : 'cyan'}
          className="col-span-1 min-h-[620px] xl:col-span-9 xl:min-h-0"
          bodyClassName="tj-geo-map-body flex min-h-0 flex-1 flex-col"
          actions={<>{staleError ? <ScreenBadge tone="gold" dot title={staleError}>刷新失败 · 显示缓存</ScreenBadge> : null}{backendDegraded ? <ScreenBadge tone="gold" dot title="后端响应 degraded=true，当前快照处于降级状态">降级数据</ScreenBadge> : null}{partiallyUnmatched ? <ScreenBadge tone="gold" dot title="GeoIP 数据不完整或存在未定位公网 IP">部分未定位</ScreenBadge> : null}<ScreenBadge tone="cyan" title={isFlat ? '离线平面世界地图，不依赖外网资源' : '离线球面 3D 底图，不依赖外网资源'}>{isFlat ? '平面矢量底图' : '3D 离线底图'}</ScreenBadge></>}
          data-testid="geo-map-panel"
        >
          <div className="tj-geo-viewbar flex shrink-0 flex-wrap items-center gap-2 border-b border-line-1/60 px-4 py-2" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
            <div className="tj-geo-view-toggle inline-flex items-center rounded-md border border-line-1 bg-bg-2/55 p-0.5" role="group" aria-label="地图视角切换" data-testid="geoview-toggle">
              <button type="button" data-testid="geoview-globe" aria-pressed={!isFlat} aria-label="切换到 3D 动态地球" title="3D 动态地球（球面投影）" onClick={() => setView('globe')} className={cn('tj-geo-view-btn inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-[11px] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500', !isFlat ? 'is-active font-medium' : 'text-ink-3 hover:text-ink-1')}><Globe2 size={13} aria-hidden />3D 地球</button>
              <button type="button" data-testid="geoview-flat" aria-pressed={isFlat} aria-label="切换到平面世界地图" title="平面世界地图（等距圆柱投影）" onClick={() => setView('flat')} className={cn('tj-geo-view-btn inline-flex items-center gap-1.5 rounded-sm px-2.5 py-1 text-[11px] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500', isFlat ? 'is-active font-medium' : 'text-ink-3 hover:text-ink-1')}><MapIcon size={13} aria-hidden />平面世界地图</button>
            </div>
            {!isFlat ? (
              <button
                type="button"
                data-testid="geo-autorotate-toggle"
                aria-pressed={autoRotate && !reduced}
                disabled={reduced}
                title={reduced ? '已启用减少动效，自动旋转关闭' : autoRotate ? '暂停地球自动旋转' : '恢复地球自动旋转'}
                aria-label={autoRotate ? '暂停地球自动旋转' : '恢复地球自动旋转'}
                onClick={() => { markInteraction(0); setAutoRotate((v) => !v); }}
                className={cn('tj-geo-view-btn inline-flex items-center gap-1.5 rounded-md border border-line-1 px-2 py-1 text-[11px] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500 disabled:cursor-not-allowed disabled:text-ink-4', autoRotate && !reduced ? 'is-active font-medium' : 'text-ink-3 hover:text-ink-1')}
              >
                {autoRotate && !reduced ? <Pause size={12} aria-hidden /> : <Play size={12} aria-hidden />}
                自动旋转
              </button>
            ) : null}
            <span className="text-[11px] text-ink-4" aria-live="polite">{isFlat ? '经纬网 · 等距圆柱投影 · 共享同一实时数据源' : '球面大圆航线 · 3D 动态地球 · 共享同一实时数据源'}</span>
          </div>
          {loading ? <div className="flex min-h-0 flex-1 items-center justify-center px-10"><ScreenSkeleton rows={7} className="w-full max-w-4xl" /></div>
            : error ? <ScreenError message={error} onRetry={() => void geoQ.refetch()} retrying={geoQ.isFetching} />
            : <>
              {notes.length > 0 ? <div className="flex shrink-0 flex-col gap-1 border-b border-line-1/60 px-4 py-2">{notes.map((n) => <div key={n.testId ?? n.text} data-testid={n.testId} className={cn('flex items-start gap-1.5 text-[11px] leading-relaxed', n.tone === 'gold' ? 'text-[color:color-mix(in_srgb,var(--tj-gold-500)_86%,var(--tj-ink-1))]' : 'text-ink-3')}><Globe2 size={12} className="mt-[2px] shrink-0" aria-hidden /><span>{n.text}</span></div>)}</div> : null}

              <div
                ref={mapRef}
                role="group"
                tabIndex={0}
                aria-label={isFlat ? '平面世界地图：拖拽或方向键平移，滚轮、加减号或 Ctrl+滚轮缩放，0 或 Escape 复位。点击落点查看 GeoIP 详情，点击攻击弧线查看攻击链与事件详情。' : '3D 地理态势地球：拖拽旋转球体，Shift 或右键拖拽平移，滚轮缩放，加减号缩放，方向键旋转，Shift 加方向键平移，0 或 Escape 复位。点击落点查看 GeoIP 详情，点击攻击弧线查看攻击链与事件详情。'}
                data-testid="geo-map"
                data-zoom={percent}
                data-motion={reduced ? 'off' : 'on'}
                data-projection={isFlat ? 'equirectangular-flat' : 'orthographic-3d'}
                data-view={view}
                data-auto-rotate={autoRotate ? 'on' : 'off'}
                data-rotating={!isFlat && autoRotate && !reduced && spinEligible ? 'on' : 'off'}
                data-lon={camera.lon.toFixed(1)}
                data-lat={camera.lat.toFixed(1)}
                data-pan-x={isFlat ? Math.round(flatCamera.panX) : Math.round(camera.panX)}
                data-pan-y={isFlat ? Math.round(flatCamera.panY) : Math.round(camera.panY)}
                data-zoom-pan-ignore
                data-zoom-pan-wheel-ignore
                className={cn('tj-geo-map relative min-h-0 flex-1 touch-none overflow-hidden outline-none select-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[color:var(--tj-cyan-500)]', isFlat ? 'tj-geo-map--flat' : 'tj-geo-map--3d', dragging === 'rotate' && !isFlat && 'is-dragging-rotate', dragging === 'pan' && 'is-dragging-pan')}
                onKeyDown={handleKeyDown}
                onPointerEnter={() => setHoveringMap(true)}
                onPointerLeave={() => { setHoveringMap(false); markInteraction(2500); }}
                onPointerDown={onPointerDown}
                onPointerMove={onPointerMove}
                onPointerUp={finishPointer}
                onPointerCancel={finishPointer}
                onContextMenu={(e) => { e.preventDefault(); }}
                onClick={(e) => {
                  if (suppressClickRef.current) { suppressClickRef.current = false; return; }
                  if (e.detail > 1) return;
                  const target = e.target as Element | null;
                  if (isNestedGeoInteractionTarget(target, e.currentTarget)) return;
                  setSelectedIp(null);
                }}
              >
                <svg viewBox={isFlat ? `0 0 ${WORLD_VIEW_W} ${WORLD_VIEW_H}` : `0 0 ${GLOBE_VIEW_W} ${GLOBE_VIEW_H}`} preserveAspectRatio="xMidYMid meet" className="absolute inset-0 h-full w-full" role="img" aria-label={isFlat ? `平面世界地图：${projectedPoints.length} 个落点，${renderedArcs.length} 条当前可见攻击弧线（等距圆柱投影）` : `3D 地球：${mapPoints.length} 个已定位落点，${renderedArcs.length} 条当前可见攻击弧线`}>
                  <defs>
                    <radialGradient id="tj-geo-globe-bg" cx="40%" cy="34%" r="72%">
                      <stop offset="0%" stopColor="var(--tj-cyan-500)" stopOpacity="0.19" />
                      <stop offset="55%" stopColor="var(--tj-cyan-700)" stopOpacity="0.12" />
                      <stop offset="100%" stopColor="var(--tj-bg-0)" stopOpacity="0.92" />
                    </radialGradient>
                    <linearGradient id="tj-geo-flat-bg" x1="0" y1="0" x2="1" y2="1"><stop offset="0%" stopColor="var(--tj-cyan-700)" stopOpacity="0.20" /><stop offset="100%" stopColor="var(--tj-bg-0)" stopOpacity="0.94" /></linearGradient>
                  </defs>
                  {isFlat ? (
                    <g data-testid="geo-viewport" data-projection="equirectangular-flat" data-zoom={flatCamera.zoom.toFixed(3)} data-pan-x={Math.round(flatCamera.panX)} data-pan-y={Math.round(flatCamera.panY)} transform={flatCameraTransform(flatCamera)}>
                      <rect x="0" y="0" width={WORLD_VIEW_W} height={WORLD_VIEW_H} rx="16" fill="url(#tj-geo-flat-bg)" stroke="var(--tj-cyan-500)" strokeOpacity="0.26" strokeWidth="1" pointerEvents="none" />
                      <g className="tj-geo-graticule tj-geo-graticule--flat" aria-hidden pointerEvents="none">{[...WORLD_GRATICULE.lon, ...WORLD_GRATICULE.lat].map((d, i) => <path key={i} d={d} />)}</g>
                      <path d={WORLD_LAND_PATH} className="tj-geo-land tj-geo-land--flat" aria-hidden pointerEvents="none" fillRule="evenodd" />
                    </g>
                  ) : (
                    <>
                  <g aria-hidden pointerEvents="none">{stars.map((s, i) => <circle key={i} cx={s.x} cy={s.y} r={s.r} fill="var(--tj-ink-3)" opacity={s.o} />)}</g>
                  <defs>
                    <radialGradient id="tj-geo-atmo" cx="50%" cy="50%" r="50%">
                      <stop offset="62%" stopColor="var(--tj-cyan-500)" stopOpacity="0" />
                      <stop offset="86%" stopColor="var(--tj-cyan-400)" stopOpacity="0.16" />
                      <stop offset="100%" stopColor="var(--tj-cyan-500)" stopOpacity="0" />
                    </radialGradient>
                  </defs>
                  <circle className="tj-geo-globe-aura" cx={GLOBE_CX + camera.panX} cy={GLOBE_CY + camera.panY} r={GLOBE_RADIUS * camera.zoom + 42} fill="url(#tj-geo-atmo)" pointerEvents="none" />
                  <circle cx={GLOBE_CX + camera.panX} cy={GLOBE_CY + camera.panY} r={GLOBE_RADIUS * camera.zoom + 10} fill="var(--tj-cyan-500)" opacity="0.055" pointerEvents="none" />
                  <g data-testid="geo-viewport" data-projection="orthographic" data-lon={camera.lon.toFixed(2)} data-lat={camera.lat.toFixed(2)} data-zoom={camera.zoom.toFixed(3)} transform={`translate(${camera.panX.toFixed(1)} ${camera.panY.toFixed(1)})`}>
                    <circle cx={GLOBE_CX} cy={GLOBE_CY} r={GLOBE_RADIUS * camera.zoom} fill="url(#tj-geo-globe-bg)" stroke="var(--tj-cyan-500)" strokeOpacity="0.36" strokeWidth="1" pointerEvents="none" />
                    <ellipse cx={GLOBE_CX} cy={GLOBE_CY} rx={GLOBE_RADIUS * camera.zoom * 1.28} ry={GLOBE_RADIUS * camera.zoom * 0.34} fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.22" strokeWidth="0.8" strokeDasharray="4 8" pointerEvents="none" transform={`rotate(-18 ${GLOBE_CX} ${GLOBE_CY})`} />
                    <circle cx={GLOBE_CX} cy={GLOBE_CY} r={GLOBE_RADIUS * camera.zoom * 1.06} fill="none" stroke="var(--tj-cyan-500)" strokeOpacity="0.14" strokeWidth="0.7" strokeDasharray="1.5 7" pointerEvents="none" />
                    <g className="tj-geo-graticule" aria-hidden pointerEvents="none">{graticule.map((d, i) => <path key={i} d={d} />)}</g>
                    <path d={landPath} className="tj-geo-land" aria-hidden pointerEvents="none" fillRule="evenodd" />
                  </g>
                    </>
                  )}
                  <g transform={isFlat ? undefined : `translate(${camera.panX.toFixed(1)} ${camera.panY.toFixed(1)})`}>
                    {/* 方向箭头 + 飞线粒子：威胁红/金，正常流量淡青；聚焦弧最后绘制并显示目的地脉冲 */}
                    {renderedArcs.map(({ key, arc, color, tone, geometry }) => {
                      const background = tone === 'normal';
                      const weight = (background ? 0.6 : 0.9) + Math.min(1.6, Math.log10((arc.flows || 1) + 1) * 0.55) + (arc.severity ? 0.3 : 0) + (arc.alert_only ? 0.2 : 0);
                      const focused = key === focusKey || key === detailArcKey;
                      const pointsVisible = geometry.visible;
                      const label = `${THREAT_META[tone].label} · ${arc.src_ip}（${countryName(arc.src_country)}）→ ${arc.dst_ip}（${countryName(arc.dst_country)}）· 会话 ${formatNumber(arc.flows)} · ${formatBytes(arc.bytes)}${arc.alert_count ? ' · 告警 ' + arc.alert_count : ''}`;
                      if (!pointsVisible) return null;
                      return (
                        <g key={key} data-geo-interactive data-zoom-pan-ignore data-testid={`geo-arc-${key}`} className={cn('tj-geo-arc-group', focused && 'is-focused', background && 'is-background')} style={{ cursor: 'pointer' }} role="button" tabIndex={0} aria-label={`${label}。查看攻击详情`} aria-haspopup="dialog" onClick={(e) => { e.stopPropagation(); openAttackDetail(key); }} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); openAttackDetail(key); } }}>
                          <title>{label}</title>
                          {focused ? <path d={geometry.d} fill="none" stroke={color} strokeWidth={weight + 4} strokeOpacity={0.18} strokeLinecap="round" pointerEvents="none" /> : null}
                          <path d={geometry.d} className={cn('tj-geo-arc-base', background && 'tj-geo-arc-base--background')} stroke={color} strokeWidth={weight} fill="none" strokeLinecap="round" pointerEvents="none" />
                          <path d={geometry.d} className={cn('tj-geo-arc', background && 'tj-geo-arc--background', focused && 'tj-geo-arc--focus')} stroke={color} strokeWidth={focused ? weight + 0.9 : weight} fill="none" strokeLinecap="round" pointerEvents="none" />
                          <path d="M 0 0 L -9 -4 L -9 4 Z" fill={color} opacity={background ? 0.55 : 0.96} transform={`translate(${geometry.endX.toFixed(1)} ${geometry.endY.toFixed(1)}) rotate(${geometry.angle.toFixed(1)})`} className="tj-geo-arc-arrow" data-geo-direction-arrow pointerEvents="none" />
                          {!reduced ? <circle r={focused ? 2.4 : 1.6} fill={color} className="tj-geo-flow-dot" aria-hidden pointerEvents="none"><animateMotion dur={`${(focused ? 2.4 : 3.2) + (arc.flows % 5) * 0.18}s`} repeatCount="indefinite" path={geometry.d} rotate="auto" /></circle> : null}
                          {!reduced && !background ? (
                            <circle r={focused ? 1.6 : 1.1} fill="#fff" opacity={focused ? 0.9 : 0.65} className="tj-geo-flow-spark" aria-hidden pointerEvents="none">
                              <animateMotion dur={`${(focused ? 1.8 : 2.6) + (arc.flows % 7) * 0.15}s`} repeatCount="indefinite" path={geometry.d} rotate="auto" />
                            </circle>
                          ) : null}
                          {!reduced && !background ? (
                            <path
                              d={geometry.d}
                              className="tj-geo-arc-stream"
                              fill="none"
                              stroke={color}
                              strokeWidth={focused ? weight + 1.4 : weight + 0.5}
                              strokeLinecap="round"
                              strokeDasharray={focused ? '10 46' : '6 54'}
                              strokeDashoffset={-(fxSeconds * (focused ? 72 : 48) + (arc.flows % 9) * 6)}
                              opacity={focused ? 0.95 : 0.7}
                              pointerEvents="none"
                            />
                          ) : null}
                          {focused ? <circle cx={geometry.endX} cy={geometry.endY} r={5} fill={color} fillOpacity={0.2} className="tj-geo-ping" pointerEvents="none" /> : null}
                          {!reduced && tone === 'malicious' ? (
                            <circle cx={geometry.endX} cy={geometry.endY} r={5 + ((fxSeconds * 22 + arc.flows) % 26)} fill="none" stroke={color} strokeWidth={1.1} opacity={Math.max(0, 0.55 - (((fxSeconds * 22 + arc.flows) % 26) / 26) * 0.55)} className="tj-geo-attack-ring" pointerEvents="none" />
                          ) : null}
                          <circle cx={geometry.endX} cy={geometry.endY} r={12} fill="transparent" stroke="transparent" /> {/* 命中区，不吞整颗地球的手势 */}
                        </g>
                      );
                    })}
                    {countryLabels.map(({ code, point }) => {
                      const pos = isFlat ? projectFlatPoint(point.longitude as number, point.latitude as number, flatCamera) : projectGlobePoint(point.longitude as number, point.latitude as number, camera);
                      if (!pos.visible) return null;
                      return <text key={`label-${code}`} x={pos.x + 7} y={pos.y - 6} className="tj-geo-label" pointerEvents="none">{truncateText(countryName(code), 12)}</text>;
                    })}
                    {projectedPoints.map(({ p, pos }) => {
                      const tone = pointTone(p), color = THREAT_META[tone].color;
                      const r = Math.min(7, 2.8 + Math.log10((p.flows || 0) + 1) * 0.9 + (p.alerts > 0 ? 0.7 : 0));
                      const sel = selectedIp === p.ip;
                      return (
                        <g key={p.ip} data-geo-marker data-zoom-pan-ignore data-testid={`geo-marker-${p.ip}`} className="tj-geo-marker" transform={`translate(${pos.x.toFixed(1)} ${pos.y.toFixed(1)})`} tabIndex={0} role="button" aria-label={`${p.ip}，${selectedLocationText(p)}，${THREAT_META[tone].label}，流量 ${formatBytes(p.bytes)}，告警 ${p.alerts}`} onClick={(e) => { e.stopPropagation(); setSelectedIp(p.ip); }} onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); setSelectedIp(p.ip); } }}>
                          <title>{`${p.ip} · ${selectedLocationText(p)} · ${THREAT_META[tone].label} · 流量 ${formatBytes(p.bytes)} · 告警 ${p.alerts}`}</title>
                          <circle r={r * 2.2} fill={color} fillOpacity={0.12} pointerEvents="none" />
                          {tone === 'malicious' ? <circle r={r} fill="none" stroke={color} strokeWidth={0.9} className="tj-geo-ping" pointerEvents="none" /> : null}
                          <circle r={r} fill={color} fillOpacity={0.92} stroke={sel ? 'var(--tj-text-1)' : 'var(--tj-bg-0)'} strokeWidth={sel ? 1.5 : 0.6} pointerEvents="none" />
                          {sel ? <circle r={r + 3.4} fill="none" stroke={color} strokeWidth={0.9} className="tj-selected-pulse" pointerEvents="none" /> : null}
                          <circle r={r + 5} fill="transparent" />
                        </g>
                      );
                    })}

                  </g>
                </svg>

                {!reduced ? <div className="tj-geo-scan" aria-hidden /> : null}
                <div className="pointer-events-none absolute left-3 top-2 z-10 hidden max-w-[calc(100%-120px)] font-mono text-[10px] leading-relaxed text-ink-4 lg:block">
                  {isFlat ? '拖拽平移 · 滚轮 / Ctrl+滚轮缩放 · +/- 缩放 · 0 复位 · 点击落点或弧线查看详情' : '拖拽旋转 · Shift/右键拖拽平移 · 滚轮缩放 · +/- 缩放 · 0 复位 · 点击弧线查看攻击详情'}
                </div>
                <div className="tj-geo-camera-readout pointer-events-none absolute bottom-[54px] left-3 z-10 hidden rounded-sm border border-line-1/60 bg-bg-1/65 px-2 py-1 font-mono text-[10px] text-ink-4 xl:block" data-testid="geo-camera-readout">
                  {isFlat ? `等距圆柱投影 · 缩放 ${percent}% · 平移 ${Math.round(flatCamera.panX)} / ${Math.round(flatCamera.panY)} · 拖拽平移` : `球心 ${camera.lon.toFixed(1)}° / ${camera.lat.toFixed(1)}° · 缩放 ${percent}% · 双指 / 右键平移`}
                </div>
                <ViewportControls className="absolute right-2 top-2 z-20" percent={percent} onZoomIn={zoomIn} onZoomOut={zoomOut} onReset={reset} canZoomIn={canZoomIn} canZoomOut={canZoomOut} canReset={!isDefault} testIdPrefix="geo-viewport" showResetLabel={false} />

                {!hasMapData ? <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center"><div className="pointer-events-auto w-[440px] max-w-[82%] rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_86%,transparent)] backdrop-blur-sm" data-testid="geo-empty" data-zoom-pan-ignore data-zoom-pan-wheel-ignore><ScreenEmpty icon={<Globe2 size={20} />} title={emptyMapTitle} description={emptyMapDesc} className="min-h-[190px]" /></div></div> : null}

                <div className="absolute bottom-3 left-3 z-10 flex flex-wrap items-center gap-3 rounded-sm border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_82%,transparent)] px-2.5 py-1.5 text-[11px] text-ink-3 backdrop-blur" data-zoom-pan-ignore data-zoom-pan-wheel-ignore onClick={(e) => e.stopPropagation()}>
                  {(Object.keys(THREAT_META) as ThreatTone[]).map((t) => <span key={t} className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full" style={{ background: THREAT_META[t].color }} aria-hidden />{THREAT_META[t].label}</span>)}
                  <span className="h-3 w-px bg-line-1" aria-hidden />
                  <span className="inline-flex items-center gap-1.5" data-testid="geo-legend-threat-arc"><svg width="27" height="10" viewBox="0 0 27 10" aria-hidden><path d="M1 7 Q 12 1 23 6" fill="none" stroke="var(--tj-cinnabar-500)" strokeWidth="1.4" /><path d="M23 6 l-4 -3 v5 z" fill="var(--tj-cinnabar-500)" /></svg>攻击/可疑 · 方向箭头</span>
                  <span className="inline-flex items-center gap-1.5" data-testid="geo-legend-normal-arc"><svg width="27" height="10" viewBox="0 0 27 10" aria-hidden><path d="M1 7 Q 12 1 23 6" fill="none" stroke="var(--tj-cyan-500)" strokeWidth="1" strokeOpacity="0.45" /><path d="M23 6 l-4 -3 v5 z" fill="var(--tj-cyan-500)" opacity="0.45" /></svg>正常流量</span>
                </div>

                {narrowViewport ? <div className="absolute left-3 top-3 z-30 flex flex-col items-start gap-1.5">
                  {focusArc ? <button type="button" data-testid="geo-focus-toggle" data-geo-interactive data-zoom-pan-ignore aria-expanded={focusExpanded} aria-controls="geo-focus-arc-card" aria-label={(focusExpanded ? '收起' : '展开') + '当前焦点弧线与攻击详情入口'} onClick={(e) => { e.stopPropagation(); setFocusExpanded((v) => !v); }} className="tj-geo-compact-chip tj-geo-focus-toggle"><Radio size={12} aria-hidden />{focusExpanded ? '收起当前焦点' : '当前焦点弧线'}</button> : null}
                  {selectedPoint ? <button type="button" data-testid="geo-point-toggle" data-geo-interactive data-zoom-pan-ignore aria-expanded={pointExpanded} aria-controls="geo-point-detail-card" aria-label={(pointExpanded ? '收起' : '展开') + '点位详情 ' + selectedPoint.ip} onClick={(e) => { e.stopPropagation(); setPointExpanded((v) => !v); }} className="tj-geo-compact-chip tj-geo-point-toggle"><Globe2 size={12} aria-hidden />{pointExpanded ? '收起点位详情' : '查看点位详情'} · <span className="font-mono">{selectedPoint.ip}</span></button> : null}
                </div> : null}

                {showFocusCard && focusArc ? <div id="geo-focus-arc-card" className="tj-geo-focus-arc absolute bottom-3 right-3 z-10 w-[300px] rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_90%,transparent)] p-2.5 backdrop-blur-md" data-testid="geo-focus-arc" data-zoom-pan-ignore data-zoom-pan-wheel-ignore onClick={(e) => e.stopPropagation()}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-ink-4"><Radio size={11} className={focusArc.tone === 'normal' ? 'text-cyan-400' : 'text-cinnabar-400'} aria-hidden />{focusArc.tone === 'normal' ? '实时流量' : '实时威胁流'}</span>
                    {pinnedArcKey === focusArc.key ? <button type="button" onClick={() => setPinnedArcKey(null)} className="text-[10px] text-cyan-400 hover:underline focus-visible:outline-none">恢复轮播</button> : reduced ? <span className="text-[10px] text-ink-4">按流量聚焦</span> : autoCycle ? <span className="text-[10px] text-ink-4">自动轮播</span> : <button type="button" onClick={() => setAutoCycle(true)} className="text-[10px] text-cyan-400 hover:underline focus-visible:outline-none" data-testid="geo-resume-carousel">继续轮播</button>}
                  </div>
                  <div className="mt-1.5 flex items-center gap-1.5 text-[13px] text-ink-1"><span className="min-w-0 flex-1 truncate" title={countryName(focusArc.arc.src_country)}>{countryName(focusArc.arc.src_country)}</span><ArrowRight size={13} className="shrink-0 text-cyan-400" aria-hidden /><span className="min-w-0 flex-1 truncate" title={countryName(focusArc.arc.dst_country)}>{countryName(focusArc.arc.dst_country)}</span>{focusArc.arc.severity ? <SeverityBadge severity={focusArc.arc.severity} size="sm" className="shrink-0" /> : <span className="shrink-0 rounded-sm px-1.5 py-0.5 text-[10px]" style={{ color: focusArc.color, border: '1px solid color-mix(in srgb, ' + focusArc.color + ' 40%, transparent)' }}>{THREAT_META[focusArc.tone].label}</span>}</div>
                  <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-ink-3"><span className="min-w-0 flex-1 truncate" title={focusArc.arc.src_ip}>{focusArc.arc.src_ip}</span><ArrowRight size={10} className="shrink-0 text-ink-4" aria-hidden /><span className="min-w-0 flex-1 truncate" title={focusArc.arc.dst_ip}>{focusArc.arc.dst_ip}</span></div>
                  <div className="mt-1.5 flex items-center gap-3 text-[11px] text-ink-4"><span>流量 <span className="tj-nums font-mono text-ink-2">{formatBytes(focusArc.arc.bytes)}</span></span><span>会话 <span className="tj-nums font-mono text-ink-2">{formatNumber(focusArc.arc.flows)}</span></span>{focusArc.arc.severity || (focusArc.arc.alert_count ?? 0) > 0 ? focusArc.arc.alert_count ? <span className="ml-auto">告警 <span className="tj-nums font-mono text-ink-2">{formatNumber(focusArc.arc.alert_count)}</span></span> : null : <span className="ml-auto inline-flex items-center gap-1" style={{ color: focusArc.color }}><span className="h-1.5 w-1.5 rounded-full" style={{ background: focusArc.color }} aria-hidden />未涉警</span>}</div>
                  {(focusArc.arc.attack_types ?? []).length > 0 ? <div className="mt-1 truncate text-[10px] text-ink-3" title={(focusArc.arc.attack_types ?? []).join('、')}>攻击类型：{(focusArc.arc.attack_types ?? []).slice(0, 3).join('、')}</div> : null}
                  <button type="button" data-testid="geo-open-attack-detail" onClick={() => openAttackDetail(focusArc.key)} className="mt-2 flex w-full items-center justify-center gap-1.5 rounded-sm border border-[color:color-mix(in_srgb,var(--tj-cyan-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_8%,transparent)] px-2 py-1.5 text-[11px] text-cyan-400 transition-colors hover:bg-[color-mix(in_srgb,var(--tj-cyan-500)_15%,transparent)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500">查看攻击详情 <ArrowRight size={12} aria-hidden /></button>
                </div> : null}

                {showPointCard && selectedPoint ? <div id="geo-point-detail-card" className="tj-geo-point-detail tj-geo-scroll tj-screen-scroll absolute right-3 top-3 z-20 w-[292px] max-w-[calc(100%-24px)] rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_28%,transparent)] bg-[color-mix(in_srgb,var(--tj-bg-1)_92%,transparent)] p-3 shadow-[0_18px_40px_-20px_var(--tj-shadow-color)] backdrop-blur-md" data-testid="geo-point-detail" data-zoom-pan-ignore data-zoom-pan-wheel-ignore onClick={(e) => e.stopPropagation()}>
                  <div className="flex items-start justify-between gap-2"><div className="min-w-0"><div className="break-all font-mono text-[13px] font-medium text-ink-1">{selectedPoint.ip}</div><div className="mt-1.5 flex flex-wrap items-center gap-1.5"><ScreenBadge tone={pointTone(selectedPoint) === 'malicious' ? 'danger' : pointTone(selectedPoint) === 'suspicious' ? 'gold' : 'cyan'}>{THREAT_META[pointTone(selectedPoint)].label}</ScreenBadge>{isInternalPoint(selectedPoint) ? <ScreenBadge tone="muted">内部网络</ScreenBadge> : <ScreenBadge tone="muted">{countryName(selectedPoint.country_code)}</ScreenBadge>}{!hasPointCoords(selectedPoint) && !isInternalPoint(selectedPoint) ? <ScreenBadge tone="gold" dot>未知位置</ScreenBadge> : null}</div></div><button type="button" onClick={() => setSelectedIp(null)} aria-label="关闭点位详情" title="关闭" className="flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"><X size={13} aria-hidden /></button></div>
                  <dl className="mt-2.5 grid grid-cols-[72px_minmax(0,1fr)] gap-x-2 gap-y-1.5 rounded-md border border-line-1 bg-bg-2/60 p-2.5 text-caption">
                    <dt className="text-ink-4">位置</dt><dd className="min-w-0 break-words text-ink-1" data-testid="geo-point-location">{selectedLocation}</dd>
                    <dt className="text-ink-4">国家或地区</dt><dd className="min-w-0 break-words text-ink-1" data-testid="geo-point-country">{isInternalPoint(selectedPoint) ? '内部网络' : countryName(selectedPoint.country_code)}</dd>
                    <dt className="text-ink-4">城市（原文）</dt><dd className="min-w-0 break-words text-ink-1" data-testid="geo-point-city">{isInternalPoint(selectedPoint) ? '—' : selectedPoint.city || '—'}</dd>
                    <dt className="text-ink-4">经纬度</dt><dd className="min-w-0 break-words font-mono text-ink-1" data-testid="geo-point-coords">{!isInternalPoint(selectedPoint) && hasPointCoords(selectedPoint) ? selectedPoint.latitude!.toFixed(4) + ', ' + selectedPoint.longitude!.toFixed(4) : '—'}</dd>
                    <dt className="text-ink-4">ASN / 组织</dt><dd className="min-w-0 break-words text-ink-2">{selectedPoint.asn || selectedPoint.as_org ? <>{selectedPoint.asn ? <span className="font-mono text-ink-1">{selectedPoint.asn}</span> : null}{selectedPoint.asn && selectedPoint.as_org ? ' · ' : ''}{selectedPoint.as_org || ''}</> : '—'}</dd>
                    <dt className="text-ink-4">流量</dt><dd className="tj-nums font-mono text-ink-1">{formatBytes(selectedPoint.bytes)}</dd>
                    <dt className="text-ink-4">会话数</dt><dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedPoint.flows)}</dd>
                    <dt className="text-ink-4">相关告警</dt><dd className={cn('tj-nums font-mono', selectedPoint.alerts > 0 ? 'text-cinnabar-400' : 'text-ink-1')}>{formatNumber(selectedPoint.alerts)}</dd>
                  </dl>
                  {selectedPoint.top_attack_types && selectedPoint.top_attack_types.length > 0 ? <div className="mt-2.5"><div className="mb-1 text-[10px] uppercase tracking-[0.16em] text-ink-4">主要攻击类型</div><div className="flex flex-wrap gap-1">{selectedPoint.top_attack_types.slice(0, 4).map((t) => <span key={t} className="rounded-sm border border-line-1 bg-bg-2 px-1.5 py-0.5 text-[10px] text-ink-3">{t}</span>)}</div></div> : null}
                  <div className="mt-3 flex flex-col gap-1.5">
                    <Button variant="primary" size="sm" icon={<Search size={13} aria-hidden />} onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${selectedPoint.ip}`)}`)} className="w-full">检索该 IP 的全流量</Button>
                    <div className="grid grid-cols-3 gap-1.5">
                      <Button variant="secondary" size="sm" data-testid="geo-point-alerts" onClick={() => navigate('/alerts?q=' + encodeURIComponent(selectedPoint.ip))}>相关告警</Button>
                      <Button variant="secondary" size="sm" data-testid="geo-point-events" onClick={() => navigate('/events?q=' + encodeURIComponent(selectedPoint.ip))}>相关事件</Button>
                      <Button variant="secondary" size="sm" data-testid="geo-point-assets" onClick={() => navigate('/assets?q=' + encodeURIComponent(selectedPoint.ip))}>相关资产</Button>
                    </div>
                  </div>
                </div> : null}
              </div>

              <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-t border-line-1/60 px-4 py-2 text-[11px] text-ink-4">
                <span className="inline-flex items-center gap-1.5"><span className="h-1.5 w-1.5 rounded-full" style={{ background: isDemo || geoipMissing ? 'var(--tj-gold-500)' : 'var(--tj-ok)' }} aria-hidden />数据源：{isDemo ? '演示 GeoIP 数据集（demo_seed）' : (isReleaseEdition && rawDemoSource) ? '内置离线地理数据集' : geoSource === 'db' ? `GeoIP 数据库匹配${geoip?.version ? '（' + geoip.version + '）' : ''}` : geoipAvailable ? `${geoip?.source === 'upgrade' ? '联网升级数据集' : '内置离线库'}${geoip?.version ? '（' + geoip.version + '）' : ''}${geoip?.record_count ? ' · ' + formatNumber(geoip.record_count) + ' 条' : ''}` : '未配置（GeoIP 缺失）'}</span>
                <span>内网资产 {formatNumber(internalCount)} 个不参与落点</span><span>未定位公网 IP {formatNumber(unknownPoints.length)} 个</span>{footerFreshness && data?.generated_at ? <span data-testid="geo-generated-at" className={footerFreshnessLabel !== '新快照' ? 'tj-geo-generated-warning font-medium' : undefined}>后端生成 <span className="tj-nums font-mono">{formatDateTime(data.generated_at)}</span>{footerFreshnessLabel ? ' · ' + footerFreshnessLabel : ''}{footerFreshness.ageMs !== null ? ' · 数据年龄 ' + formatFreshnessAge(footerFreshness.ageMs) : ''}</span> : null}<span className="ml-auto inline-flex items-center gap-1.5 text-ink-4">{isFlat ? '等距圆柱平面投影 · 离线矢量底图 · 无外网依赖' : '球面 3D 投影 · 离线矢量底图 · 无外网依赖'}</span>
              </div>
            </>}
        </ScreenPanel>

        <div className="tj-geo-side col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-3" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
          <div className="tj-geo-stream-panel shrink-0" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
            {narrowViewport ? <button type="button" data-testid="geo-stream-toggle" aria-expanded={streamExpanded} aria-controls="geo-live-stream-region" onClick={() => setStreamExpanded((v) => !v)} className="tj-geo-stream-toggle"><Radio size={13} aria-hidden /><span>{streamExpanded ? '收起实时攻击流' : `展开实时攻击流 · ${formatNumber(arcs.length)} 条`}</span><span aria-hidden>{streamExpanded ? '−' : '+'}</span></button> : null}
            <div id="geo-live-stream-region" hidden={narrowViewport && !streamExpanded}>
            {!narrowViewport || streamExpanded ? <ScreenPanel title="实时攻击流" eyebrow="LIVE ATTACK STREAM" tone="danger" className="h-[286px] min-h-0" bodyClassName="tj-geo-scroll tj-screen-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain px-2.5 pb-2.5" actions={<ScreenBadge tone="danger" dot>实时</ScreenBadge>} data-testid="geo-attack-stream">
              {loading ? <ScreenSkeleton rows={4} /> : arcs.length === 0 ? <ScreenEmpty icon={<Radio size={18} />} title="暂无攻击弧线" description="当前时间窗内没有可定位的公网到公网流量；内网与未定位 IP 不参与弧线绘制。" className="min-h-[120px]" /> : <ul className="flex flex-col gap-1" aria-label="实时攻击流列表，滚轮可上下滚动">
                {arcs.map(({ key, arc, color }) => {
                  const active = key === focusKey;
                  return <li key={key}><button type="button" onClick={() => openAttackDetail(key)} aria-pressed={pinnedArcKey === key} aria-haspopup="dialog" title="查看攻击详情并锁定该攻击弧线" className={cn('flex w-full items-center gap-2 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500', active && 'bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_9%,transparent)]')}>
                    <span className="h-2 w-2 shrink-0 rounded-full" style={{ background: color, boxShadow: active ? `0 0 0 3px color-mix(in srgb, ${color} 24%, transparent)` : undefined }} aria-hidden />
                    <span className="min-w-0 flex-1"><span className="flex items-center justify-between gap-2"><span className="flex min-w-0 items-center gap-1 truncate text-[12px] text-ink-1"><span className="truncate">{countryName(arc.src_country)}</span><span className="shrink-0 text-cyan-400">→</span><span className="truncate">{countryName(arc.dst_country)}</span></span><span className="tj-nums shrink-0 font-mono text-[11px] text-ink-2">{formatBytes(arc.bytes)}</span></span><span className="mt-0.5 flex items-center justify-between gap-2 font-mono text-[10px] text-ink-4"><span className="min-w-0 truncate">{arc.src_ip} → {arc.dst_ip}</span><span className="shrink-0">{formatNumber(arc.flows)} 会话</span></span></span>
                  </button></li>;
                })}</ul>}
            </ScreenPanel> : null}
            </div>
          </div>

          <div className="tj-geo-country-wrap flex min-h-0 flex-1 flex-col" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
            <ScreenPanel title="国家 / 地区排行" eyebrow="TOP COUNTRIES" subtitle={isFlat ? '按流量 · 点击定位平面地图' : '按流量 · 点击定位球面'} tone="gold" className="min-h-[240px] flex-1 max-h-[440px]" bodyClassName="tj-geo-scroll tj-screen-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 pb-2.5" actions={<ScreenBadge tone="gold">{formatNumber(countries.length)}</ScreenBadge>} data-testid="geo-country-list">
              {loading ? <ScreenSkeleton rows={6} /> : countries.length === 0 ? <ScreenEmpty icon={<Globe2 size={18} />} title="暂无国家流量统计" description="仅统计已定位的公网 IP；内网与未知归属 IP 不计入国家排行。" className="min-h-[150px]" /> : (() => {
                const maxBytes = Math.max(1, ...countries.map((c) => c.bytes));
                return <ul className="flex flex-col gap-1" aria-label="国家地区排行列表，滚轮可上下滚动">{countries.slice(0, 12).map((c, idx) => {
                  const code = ccLabel(c.country_code); const target = firstPointByCountry.get(code); const selected = Boolean(target && selectedIp === target.ip); const pct = Math.max(2, Math.round((c.bytes / maxBytes) * 100));
                  return <li key={`${code}-${idx}`}><button type="button" disabled={!target} onClick={() => { if (!target) return; setSelectedIp(target.ip); setAutoCycle(false); if (isFlat) setFlatCamera((cam) => focusFlatLocation(cam, target.longitude as number, target.latitude as number)); else setCamera((cam) => focusGlobeLocation(cam, target.longitude as number, target.latitude as number)); }} title={target ? `定位到 ${target.ip}` : '当前无已定位点位'} aria-label={target ? `定位到 ${countryName(c.country_code)}，${target.ip}` : `${countryName(c.country_code)}，当前无已定位点位`} className={cn('group w-full rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500 disabled:cursor-default disabled:hover:bg-transparent', selected && 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)]')}>
                    <span className="flex items-center gap-2"><span className="tj-nums w-4 shrink-0 font-mono text-[10px] text-ink-4">{String(idx + 1).padStart(2, '0')}</span><span className="shrink-0 rounded-sm border border-line-1 bg-bg-3/70 px-1 py-px font-mono text-[10px] text-cyan-400">{code}</span><span className="min-w-0 flex-1 truncate text-[12px] text-ink-1" title={countryName(c.country_code)}>{countryName(c.country_code)}</span><span className="tj-nums shrink-0 font-mono text-[11px] text-ink-1">{formatBytes(c.bytes)}</span></span>
                    <span className="mt-1 flex items-center gap-2 pl-6"><span className="h-1 min-w-0 flex-1 overflow-hidden rounded-full bg-bg-3"><span className="block h-full rounded-full" style={{ width: `${pct}%`, background: 'linear-gradient(90deg, color-mix(in srgb, var(--tj-cyan-500) 45%, transparent), var(--tj-gold-500))' }} /></span><span className="tj-nums shrink-0 text-[10px] text-ink-4">会话 {formatNumber(c.flows)}</span>{c.alerts > 0 ? <span className="tj-nums shrink-0 text-[10px] text-cinnabar-400">告警 {formatNumber(c.alerts)}</span> : null}</span>
                  </button></li>;
                })}</ul>;
              })()}
            </ScreenPanel>
          </div>

          <div className="tj-geo-unknown-wrap shrink-0" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
            <ScreenPanel title="未知位置" eyebrow="UNLOCATED" subtitle="GeoIP 未命中公网 IP / 内网汇总" className="h-[194px] min-h-0" bodyClassName="tj-geo-scroll tj-screen-scroll min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 pb-2.5" actions={<ScreenBadge tone={unknownPoints.length > 0 || geoSource === 'none' ? 'gold' : 'muted'}>{formatNumber(unknownPoints.length)}</ScreenBadge>} data-testid="geo-unknown-panel">
              {loading ? <ScreenSkeleton rows={2} /> : <div className="flex flex-col gap-1.5">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-4"><span>内网资产 {formatNumber(internalCount)} 个（不落图）</span>{geoSource === 'none' ? <span className="text-gold-500">未配置 GeoIP 数据库</span> : null}</div>
                {unknownPoints.length === 0 ? <div className="flex items-center gap-1.5 py-1 text-[11px] text-ink-3"><span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden />全部公网 IP 均已定位</div> : <ul className="flex flex-col gap-0.5">{unknownPoints.slice(0, 20).map((p) => <li key={p.ip}><button type="button" onClick={() => setSelectedIp(p.ip)} className={cn('flex w-full items-center gap-2 rounded-sm px-1.5 py-1 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500', selectedIp === p.ip && 'bg-[color-mix(in_srgb,var(--tj-gold-500)_12%,transparent)]')}><span className="min-w-0 flex-1 truncate font-mono text-[11px] text-ink-2">{p.ip}</span><span className="shrink-0 rounded-sm border border-line-1 px-1 py-px text-[10px] text-gold-500">未知</span><span className="tj-nums shrink-0 font-mono text-[10px] text-ink-4">{formatBytes(p.bytes)}</span>{p.alerts > 0 ? <span className="tj-nums shrink-0 font-mono text-[10px] text-cinnabar-400">告警 {p.alerts}</span> : null}</button></li>)}</ul>}
              </div>}
            </ScreenPanel>
          </div>
        </div>
      </div>
      <GeoAttackDetail arc={detailArc?.arc ?? null} color={detailArc?.color ?? 'var(--tj-cyan-500)'} tone={detailArc?.tone ?? 'normal'} win={win} countryName={countryName} pointByIp={pointByIp} onClose={() => setDetailArcKey(null)} />
    </div>
  );
}
