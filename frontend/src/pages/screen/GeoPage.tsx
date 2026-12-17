import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Globe2, Radio, RefreshCw, Search, X } from 'lucide-react';
import { dashboardsApi } from '@/api/ops/dashboards';
import { Button } from '@/components/ui/Button';
import { SeverityBadge } from '@/components/domain/SeverityBadge';
import { cn } from '@/lib/cn';
import { formatBytes, formatNumber, formatRelativeTime } from '@/lib/format';
import { useIsReleaseEdition } from '@/lib/edition';
import type { GeoArc, GeoPoint, GeoResponse, ScreenWindow } from '@/types/screen';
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
import { usePrefersReducedMotion, useScreenLive, useScreenWindow } from './hooks';
import { ViewportControls } from './components/ViewportControls';
import { useZoomPan } from './useZoomPan';
import { screenQueryRefetchInterval } from './realtime';
import { resolveGeoState } from './geoState';
import { countryNameZh } from './countryZh';
import { THREAT_META, normalizeThreatLevel, truncateText, type ThreatTone } from './utils';
import { arcThreatColor, arcTone, sortArcsByThreat } from './geoArcs';
import {
  WORLD_GRATICULE,
  WORLD_LAND_PATH,
  WORLD_VIEW_H,
  WORLD_VIEW_W,
  arcPath,
  projectLonLat,
} from './worldMap';

const MAX_DRAW_ARCS = 28;

/** 把浏览器 client 坐标映射到 SVG viewBox 单位（考虑 preserveAspectRatio="xMidYMid meet" 的留白）。 */
function mapGeoPointer(el: HTMLElement, clientX: number, clientY: number): { x: number; y: number } {
  const rect = el.getBoundingClientRect();
  const scale = Math.min(rect.width / WORLD_VIEW_W, rect.height / WORLD_VIEW_H) || 1;
  const offsetX = (rect.width - WORLD_VIEW_W * scale) / 2;
  const offsetY = (rect.height - WORLD_VIEW_H * scale) / 2;
  return { x: (clientX - rect.left - offsetX) / scale, y: (clientY - rect.top - offsetY) / scale };
}

function finiteCoord(lat: unknown, lng: unknown): boolean {
  return (
    typeof lat === 'number' &&
    typeof lng === 'number' &&
    Number.isFinite(lat) &&
    Number.isFinite(lng) &&
    Math.abs(lat) <= 90 &&
    Math.abs(lng) <= 180
  );
}

function isInternalPoint(p: GeoPoint): boolean {
  return Boolean(p.is_internal) || (p.country_code ?? '').toUpperCase() === 'LAN';
}

function hasPointCoords(p: GeoPoint): boolean {
  return finiteCoord(p.latitude, p.longitude);
}

/** 可落图点位：公网 + 具备有效经纬度 */
function isMappablePoint(p: GeoPoint): boolean {
  return !isInternalPoint(p) && hasPointCoords(p);
}

function hasArcCoords(a: GeoArc): boolean {
  return finiteCoord(a.src_latitude, a.src_longitude) && finiteCoord(a.dst_latitude, a.dst_longitude);
}

function pointTone(p: GeoPoint): ThreatTone {
  return normalizeThreatLevel(p.threat_level);
}

/** 国家代码规范化：XX / LAN / 空 → ?? */
function ccLabel(code?: string | null): string {
  const c = (code ?? '').trim().toUpperCase();
  return c && c !== 'XX' && c !== 'LAN' ? c : '??';
}

interface DisplayArc {
  key: string;
  arc: GeoArc;
  color: string;
  tone: ThreatTone;
}

function arcKey(a: GeoArc, idx: number): string {
  return a.src_ip + '->' + a.dst_ip + '#' + idx;
}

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

export default function GeoPage() {
  const navigate = useNavigate();
  const [win, setWin] = useScreenWindow('realtime');
  const reduced = usePrefersReducedMotion();
  const geoQ = useQuery({
    queryKey: ['screen', 'geo', win],
    queryFn: ({ signal }) => dashboardsApi.geo(win, signal),
    staleTime: win === 'realtime' ? 2_000 : 10_000,
    placeholderData: (prev) => (prev && prev.window === win ? prev : undefined),
    refetchInterval: (query) => screenQueryRefetchInterval(win, query),
  });
  useScreenLive({ window: win });

  const [selectedIp, setSelectedIp] = useState<string | null>(null);
  const [pinnedArcKey, setPinnedArcKey] = useState<string | null>(null);
  const [cycle, setCycle] = useState(0);
  const [autoCycle, setAutoCycle] = useState(true);

  // ---- 详细查看：地图缩放 / 平移 / 复位（SVG viewBox 坐标系） ----
  const mapRef = useRef<HTMLDivElement | null>(null);
  const stopAutoCycle = useCallback(() => setAutoCycle(false), []);
  const {
    view,
    percent,
    zoomIn,
    zoomOut,
    reset,
    onKeyDown,
    handlers,
    canZoomIn,
    canZoomOut,
    isDefault,
    didPan,
  } = useZoomPan({
    contentWidth: WORLD_VIEW_W,
    contentHeight: WORLD_VIEW_H,
    viewportWidth: WORLD_VIEW_W,
    viewportHeight: WORLD_VIEW_H,
    minZoom: 1,
    maxZoom: 4,
    containerRef: mapRef,
    mapPointer: mapGeoPointer,
    onInteract: stopAutoCycle,
  });

  // 切换时间窗时清空选中/锁定与视角，避免残留旧窗口的选择
  useEffect(() => {
    setSelectedIp(null);
    setPinnedArcKey(null);
    setCycle(0);
    setAutoCycle(true);
    reset();
  }, [win, reset]);

  const data: GeoResponse | undefined = geoQ.data;
  const points = useMemo(() => data?.points ?? [], [data]);
  const countries = useMemo(() => data?.countries ?? [], [data]);
  const geoSource = data?.geo_source ?? 'none';
  const degraded = Boolean(data?.degraded);
  const geoip = data?.geoip;
  const publicPointCount = points.reduce((n, p) => n + (isInternalPoint(p) ? 0 : 1), 0);
  const { geoipAvailable, geoipMissing, noTraffic, noPublicTraffic, partiallyUnmatched } = resolveGeoState(data, publicPointCount);

  const mapPoints = useMemo(
    () => points.filter(isMappablePoint).sort((a, b) => b.flows - a.flows || a.ip.localeCompare(b.ip)),
    [points],
  );
  const unknownPoints = useMemo(
    () =>
      points
        .filter((p) => !isInternalPoint(p) && !hasPointCoords(p))
        .sort((a, b) => b.flows - a.flows || a.ip.localeCompare(b.ip)),
    [points],
  );
  const internalCount = useMemo(() => {
    const fromAssets = data?.internal_assets?.total;
    const fromPoints = points.filter(isInternalPoint).length;
    return Math.max(Number(fromAssets ?? 0) || 0, fromPoints);
  }, [data, points]);

  const pointByIp = useMemo(() => {
    const m = new Map<string, GeoPoint>();
    for (const p of points) m.set(p.ip, p);
    return m;
  }, [points]);

  const countryNames = useMemo(() => {
    const m = new Map<string, string>();
    for (const c of countries) {
      const code = ccLabel(c.country_code);
      if (code !== '??' && c.country_name) m.set(code, c.country_name);
    }
    for (const p of points) {
      const code = ccLabel(p.country_code);
      if (code !== '??' && p.country_name && p.country_name !== '未知' && !m.has(code)) m.set(code, p.country_name);
    }
    return m;
  }, [countries, points]);

  const countryName = (code?: string | null): string => {
    return displayCountryName(code, countryNames.get(ccLabel(code)) ?? null);
  };

  /** 按严重级 + 会话数排序后的攻击弧线（仅公网↔公网且两端有经纬度） */
  const arcs = useMemo<DisplayArc[]>(() => {
    const raw = (data?.arcs ?? []).filter(hasArcCoords);
    const mapped = raw.map((arc, idx) => ({
      key: arcKey(arc, idx),
      arc,
      color: arcThreatColor(arc),
      tone: arcTone(arc),
    }));
    // 后端已按威胁优先排序；前端再排一次，保证旧缓存/自定义数据也把恶意、可疑弧线放前面。
    return sortArcsByThreat(mapped).slice(0, MAX_DRAW_ARCS);
  }, [data]);
  const threatArcCount = useMemo(() => arcs.filter((a) => a.tone !== 'normal').length, [arcs]);
  /** 聚焦轮播只轮询攻击/可疑弧线；没有威胁弧线时才回退到全部弧线。 */
  const focusPool = useMemo(() => {
    const threats = arcs.filter((a) => a.tone !== 'normal');
    return threats.length > 0 ? threats : arcs;
  }, [arcs]);

  // 实时攻击流轮播：聚焦弧线按固定节奏切换（减少动效 / 仅 1 条 / 用户开始缩放平移后停止，可手动继续）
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

  // 聚焦弧线最后绘制，避免被其他弧线遮挡
  const renderArcs = useMemo(() => {
    if (!focusKey) return arcs;
    const others = arcs.filter((a) => a.key !== focusKey);
    const focus = arcs.find((a) => a.key === focusKey);
    return focus ? [...others, focus] : arcs;
  }, [arcs, focusKey]);

  const selectedPoint = selectedIp ? pointByIp.get(selectedIp) ?? null : null;

  /** 国家名标注：每个国家取流量最大且已定位的点位（Top 8） */
  const countryLabels = useMemo(() => {
    const byCode = new Map<string, GeoPoint[]>();
    for (const p of mapPoints) {
      const code = ccLabel(p.country_code);
      if (code === '??') continue;
      const list = byCode.get(code);
      if (list) list.push(p);
      else byCode.set(code, [p]);
    }
    return Array.from(byCode.entries())
      .map(([code, list]) => {
        const top = [...list].sort((a, b) => b.flows - a.flows)[0];
        return { code, point: top, flows: list.reduce((sum, p) => sum + p.flows, 0) };
      })
      .sort((a, b) => b.flows - a.flows)
      .slice(0, 8);
  }, [mapPoints]);

  /** 国家列表点击：定位到该国家流量最大的点位 */
  const firstPointByCountry = useMemo(() => {
    const m = new Map<string, GeoPoint>();
    for (const p of mapPoints) {
      const code = ccLabel(p.country_code);
      if (code === '??') continue;
      const cur = m.get(code);
      if (!cur || p.flows > cur.flows) m.set(code, p);
    }
    return m;
  }, [mapPoints]);

  const togglePinnedArc = (key: string) => {
    setPinnedArcKey((prev) => (prev === key ? null : key));
  };

  const loading = geoQ.isLoading && !data;
  const error = geoQ.isError && !data ? (geoQ.error instanceof Error ? geoQ.error.message : '地理态势数据加载失败') : null;
  const staleError = geoQ.isError && data ? (geoQ.error instanceof Error ? geoQ.error.message : '刷新失败') : null;

  const isReleaseEdition = useIsReleaseEdition();
  const rawDemoSource = geoSource === 'demo_seed';
  const isDemo = !isReleaseEdition && rawDemoSource;
  const datasetLabel = geoip?.source === 'upgrade' ? 'GeoIP 升级数据集' : 'GeoIP 内置库';
  const sourceLabel = isDemo
    ? '演示数据'
    : (isReleaseEdition && rawDemoSource)
      ? '内置地理库'
      : geoSource === 'db'
        ? 'GeoIP 数据库'
        : geoipAvailable
          ? datasetLabel
          : '未配置 GeoIP';
  const sourceTone: 'gold' | 'cyan' = isDemo || geoipMissing ? 'gold' : 'cyan';

  const notes: { tone: 'gold' | 'danger' | 'cyan'; text: string; testId?: string }[] = [];
  if (data) {
    if (isDemo) {
      notes.push({
        tone: 'gold',
        testId: 'geo-demo-note',
        text: '演示数据：当前地图落点与归属来自内置演示 GeoIP 数据集（demo_seed），用于展示地理态势效果，不代表真实 IP 归属。',
      });
    } else if (geoipMissing) {
      notes.push({
        tone: 'gold',
        testId: 'geo-none-note',
        text: 'GeoIP 缺失：未命中 GeoIP 数据库的公网 IP 归属显示为「未知」，不在地图上落点；内网资产不参与地理落点。',
      });
    } else if (noTraffic) {
      notes.push({
        tone: 'gold',
        testId: 'geo-no-traffic-note',
        text: `GeoIP 数据集已生效（${geoip?.source === 'upgrade' ? '升级数据集' : '内置离线库'}${geoip?.version ? ' ' + geoip.version : ''}${geoip?.record_count ? '，' + formatNumber(geoip.record_count) + ' 条记录' : ''}）；当前时间窗内暂无流量，因此没有地图落点。捕获到流量后将自动落点，也可切换时间窗查看历史流量。`,
      });
    } else if (noPublicTraffic) {
      notes.push({
        tone: 'gold',
        testId: 'geo-no-public-note',
        text: 'GeoIP 数据集已生效；当前时间窗内仅有内网流量，没有公网 IP 可绘制地理落点，内网资产不参与地理落点。',
      });
    }
    if (partiallyUnmatched) {
      notes.push({
        tone: 'gold',
        testId: 'geo-degraded-note',
        text: '定位数据不完整：部分公网 IP 未命中 GeoIP 数据库，已归入「未知位置」。',
      });
    }
  }

  const hasMapData = mapPoints.length > 0 || arcs.length > 0;
  const emptyMapTitle = geoipMissing
    ? 'GeoIP 缺失，暂无地图落点'
    : noTraffic
      ? '当前时间窗暂无流量'
      : noPublicTraffic
        ? '当前时间窗暂无公网流量'
        : '暂无可定位的地理数据';
  const emptyMapDesc = geoipMissing
    ? '未配置 GeoIP 数据库，公网 IP 归属显示为未知；内网资产不参与地理落点。可在「系统管理 → 系统设置 → GeoIP 管理」补充数据后重试。'
    : noTraffic
      ? `GeoIP 数据集已生效${geoip?.version ? '（版本 ' + geoip.version + '）' : ''}，但当前时间窗内没有采集到流量，暂无可绘制的地理落点。可切换时间窗查看历史流量；若实时窗口一直没有流量，请检查采集链路与网卡收包状态。`
      : noPublicTraffic
        ? 'GeoIP 数据集已生效；当前时间窗内只有内网流量，内网资产不参与地理落点。出现公网流量后将自动落点。'
        : '当前时间窗内没有位于公网且已定位的流量。内网资产与未定位公网 IP 不绘制在地图上，可在右侧「未知位置」查看。';

  return (
    <div className="flex h-full min-h-0 flex-col gap-3" data-testid="geo-page">
      <ScreenHeader
        eyebrow="SCREEN · 03 / GEO"
        title="地理态势"
        description={isReleaseEdition ? '全球攻击来源与落点分布：离线矢量地图渲染攻击弧线与威胁落点；恶意（红）、可疑（金）弧线优先展示并参与聚焦轮播，正常流量仅作淡色背景，弧线粗细代表会话规模；GeoIP 缺失会明确标注。' : '全球攻击来源与落点分布：离线矢量地图渲染攻击弧线与威胁落点；恶意（红）、可疑（金）弧线优先展示并参与聚焦轮播，正常流量仅作淡色背景，弧线粗细代表会话规模；GeoIP 缺失与演示数据会明确标注。'}
      >
        <ScreenBadge tone={sourceTone} dot title="地理数据来源">
          {sourceLabel}
        </ScreenBadge>
        <ScreenFreshness updatedAt={geoQ.dataUpdatedAt || null} isError={geoQ.isError} loading={loading} />
        <ScreenWindowSwitch value={win} onChange={(w: ScreenWindow) => setWin(w)} />
        <button
          type="button"
          onClick={() => void geoQ.refetch()}
          disabled={geoQ.isFetching}
          className="flex h-8 w-8 items-center justify-center rounded-md border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none disabled:opacity-50"
          aria-label="刷新地理态势数据"
          title="刷新地理态势数据"
        >
          <RefreshCw size={14} className={cn(geoQ.isFetching && 'animate-spin')} aria-hidden />
        </button>
      </ScreenHeader>

      <div className="tj-screen-grid grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-12">
        {/* 地图主面板 */}
        <ScreenPanel
          title="全球攻击态势"
          eyebrow="GLOBAL THREAT MAP"
          subtitle={
            loading
              ? undefined
              : `${formatNumber(mapPoints.length)} 个落点 · ${formatNumber(arcs.length)} 条弧线（攻击/可疑 ${formatNumber(threatArcCount)}）`
          }
          tone={isDemo ? 'gold' : 'cyan'}
          className="col-span-1 xl:col-span-9"
          bodyClassName="flex min-h-0 flex-1 flex-col"
          actions={
            <>
              {staleError ? (
                <ScreenBadge tone="gold" dot title={staleError}>
                  刷新失败 · 显示缓存
                </ScreenBadge>
              ) : null}
              {partiallyUnmatched ? (
                <ScreenBadge tone="gold" dot title="GeoIP 数据不完整或存在未定位公网 IP">
                  部分未定位
                </ScreenBadge>
              ) : null}
              <ScreenBadge tone="cyan" title="离线矢量底图，不依赖外网资源">
                离线底图
              </ScreenBadge>
            </>
          }
          data-testid="geo-map-panel"
        >
          {loading ? (
            <div className="flex min-h-0 flex-1 items-center justify-center px-10">
              <ScreenSkeleton rows={7} className="w-full max-w-4xl" />
            </div>
          ) : error ? (
            <ScreenError message={error} onRetry={() => void geoQ.refetch()} retrying={geoQ.isFetching} />
          ) : (
            <>
              {notes.length > 0 ? (
                <div className="flex shrink-0 flex-col gap-1 border-b border-line-1/60 px-4 py-2">
                  {notes.map((n) => (
                    <div
                      key={n.testId ?? n.text}
                      data-testid={n.testId}
                      className={cn(
                        'flex items-start gap-1.5 text-[11px] leading-relaxed',
                        n.tone === 'gold'
                          ? 'text-[color:color-mix(in_srgb,var(--tj-gold-500)_86%,var(--tj-ink-1))]'
                          : 'text-ink-3',
                      )}
                    >
                      <Globe2 size={12} className="mt-[2px] shrink-0" aria-hidden />
                      <span>{n.text}</span>
                    </div>
                  ))}
                </div>
              ) : null}

              <div
                ref={mapRef}
                role="group"
                tabIndex={0}
                aria-label="离线世界地图：滚轮或双指缩放，拖拽平移，方向键平移，加减号缩放，0 复位。点击落点或弧线查看详情。"
                data-zoom={percent}
                data-motion={reduced ? 'off' : 'on'}
                className="tj-geo-map tj-viewport relative min-h-0 flex-1 touch-none overflow-hidden outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-[color:var(--tj-cyan-500)]"
                data-testid="geo-map"
                onKeyDown={onKeyDown}
                {...handlers}
                onClick={(e) => {
                  // 拖拽平移后的 click / 双击的第二下不当作“点空白清除选中”
                  if (didPan() || e.detail > 1) return;
                  const target = e.target as Element | null;
                  if (target && typeof target.closest === 'function' && (target.closest('[data-geo-marker]') || target.closest('[data-geo-interactive]'))) {
                    return;
                  }
                  setSelectedIp(null);
                }}
              >
                <svg
                  viewBox={`0 0 ${WORLD_VIEW_W} ${WORLD_VIEW_H}`}
                  preserveAspectRatio="xMidYMid meet"
                  className="absolute inset-0 h-full w-full"
                  role="img"
                  aria-label={`离线世界地图：${mapPoints.length} 个地理落点，${arcs.length} 条攻击弧线`}
                >
                  <defs>
                    <radialGradient id="tj-geo-glow" cx="50%" cy="46%" r="62%">
                      <stop offset="0%" stopColor="var(--tj-cyan-500)" stopOpacity="0.30" />
                      <stop offset="60%" stopColor="var(--tj-cyan-700)" stopOpacity="0.12" />
                      <stop offset="100%" stopColor="var(--tj-bg-0)" stopOpacity="0" />
                    </radialGradient>
                  </defs>
                  <g
                    data-testid="geo-viewport"
                    transform={`translate(${view.tx} ${view.ty}) scale(${view.k})`}
                  >
                  <rect x={0} y={0} width={WORLD_VIEW_W} height={WORLD_VIEW_H} fill="url(#tj-geo-glow)" pointerEvents="none" />

                  {/* 经纬网 */}
                  <g className="tj-geo-graticule" aria-hidden>
                    {WORLD_GRATICULE.lon.map((d, i) => (
                      <path key={`lon-${i}`} d={d} />
                    ))}
                    {WORLD_GRATICULE.lat.map((d, i) => (
                      <path key={`lat-${i}`} d={d} />
                    ))}
                  </g>

                  {/* 陆地轮廓 */}
                  <path d={WORLD_LAND_PATH} className="tj-geo-land" aria-hidden />

                  {/* 攻击弧线（聚焦弧线最后绘制；正常流量为淡色背景） */}
                  {renderArcs.map(({ key, arc, color, tone }) => {
                    const d = arcPath(
                      arc.src_latitude as number,
                      arc.src_longitude as number,
                      arc.dst_latitude as number,
                      arc.dst_longitude as number,
                    );
                    const dst = projectLonLat(arc.dst_longitude as number, arc.dst_latitude as number);
                    const background = tone === 'normal';
                    const weight = (background ? 0.6 : 0.9) + Math.min(1.6, Math.log10((arc.flows || 1) + 1) * 0.55) + (arc.severity ? 0.3 : 0) + (arc.alert_only ? 0.2 : 0);
                    const focused = key === focusKey;
                    return (
                      <g
                        key={key}
                        data-geo-interactive
                        data-zoom-pan-ignore
                        className="tj-geo-arc-group"
                        style={{ cursor: 'pointer' }}
                        onClick={(e) => {
                          e.stopPropagation();
                          togglePinnedArc(key);
                        }}
                      >
                        <title>
                          {`${THREAT_META[tone].label} · ${arc.src_ip}（${countryName(arc.src_country)}）→ ${arc.dst_ip}（${countryName(arc.dst_country)}）· 会话 ${formatNumber(arc.flows)} · ${formatBytes(arc.bytes)}${arc.alert_count ? ' · 告警 ' + arc.alert_count : ''}`}
                        </title>
                        {focused ? (
                          <path d={d} fill="none" stroke={color} strokeWidth={weight + 3.4} strokeOpacity={0.16} strokeLinecap="round" />
                        ) : null}
                        <path d={d} className={cn('tj-geo-arc-base', background && 'tj-geo-arc-base--background')} stroke={color} strokeWidth={weight} />
                        <path
                          d={d}
                          className={cn('tj-geo-arc', background && 'tj-geo-arc--background', focused && 'tj-geo-arc--focus')}
                          stroke={color}
                          strokeWidth={focused ? weight + 0.9 : weight}
                        />
                        {focused ? (
                          <circle cx={dst.x} cy={dst.y} r={5} fill={color} fillOpacity={0.2} className="tj-geo-ping" />
                        ) : null}
                      </g>
                    );
                  })}

                  {/* 国家名标注 */}
                  {countryLabels.map(({ code, point }) => {
                    const pos = projectLonLat(point.longitude as number, point.latitude as number);
                    return (
                      <text
                        key={`label-${code}`}
                        x={pos.x + 7}
                        y={pos.y - 6}
                        className="tj-geo-label"
                        pointerEvents="none"
                      >
                        {truncateText(countryName(code), 12)}
                      </text>
                    );
                  })}

                  {/* 威胁落点 */}
                  {mapPoints.map((p) => {
                    const pos = projectLonLat(p.longitude as number, p.latitude as number);
                    const tone = pointTone(p);
                    const color = THREAT_META[tone].color;
                    const r = Math.min(7, 2.8 + Math.log10((p.flows || 0) + 1) * 0.9 + (p.alerts > 0 ? 0.7 : 0));
                    const sel = selectedIp === p.ip;
                    return (
                      <g
                        key={p.ip}
                        data-geo-marker
                        data-zoom-pan-ignore
                        className="tj-geo-marker"
                        transform={`translate(${pos.x.toFixed(1)} ${pos.y.toFixed(1)})`}
                        tabIndex={0}
                        role="button"
                        aria-label={`${p.ip}，${selectedLocationText(p)}，${THREAT_META[tone].label}，流量 ${formatBytes(p.bytes)}，告警 ${p.alerts}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedIp(p.ip);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            e.stopPropagation();
                            setSelectedIp(p.ip);
                          }
                        }}
                      >
                        <title>
                          {`${p.ip} · ${selectedLocationText(p)} · ${THREAT_META[tone].label} · 流量 ${formatBytes(p.bytes)} · 告警 ${p.alerts}`}
                        </title>
                        <circle r={r * 2.2} fill={color} fillOpacity={0.12} />
                        {tone === 'malicious' ? (
                          <circle r={r} fill="none" stroke={color} strokeWidth={0.9} className="tj-geo-ping" />
                        ) : null}
                        <circle
                          r={r}
                          fill={color}
                          fillOpacity={0.92}
                          stroke={sel ? 'var(--tj-text-1)' : 'var(--tj-bg-0)'}
                          strokeWidth={sel ? 1.5 : 0.6}
                        />
                        {sel ? <circle r={r + 3.4} fill="none" stroke={color} strokeWidth={0.9} className="tj-selected-pulse" /> : null}
                      </g>
                    );
                  })}
                  </g>
                </svg>

                {!reduced ? <div className="tj-geo-scan" aria-hidden /> : null}

                <div className="pointer-events-none absolute left-3 top-2 z-10 hidden font-mono text-[10px] text-ink-4 sm:block">
                  滚轮 / 双指缩放 · 拖拽平移 · 双击放大 · 0 复位
                </div>
                <ViewportControls
                  className="absolute right-2 top-2 z-20"
                  percent={percent}
                  onZoomIn={zoomIn}
                  onZoomOut={zoomOut}
                  onReset={reset}
                  canZoomIn={canZoomIn}
                  canZoomOut={canZoomOut}
                  canReset={!isDefault}
                  testIdPrefix="geo-viewport"
                  showResetLabel={false}
                />

                {/* 空态（无落点且无弧线） */}
                {!hasMapData ? (
                  <div className="pointer-events-none absolute inset-0 z-10 flex items-center justify-center">
                    <div className="pointer-events-auto w-[440px] max-w-[82%] rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_86%,transparent)] backdrop-blur-sm" data-testid="geo-empty" data-zoom-pan-ignore data-zoom-pan-wheel-ignore>
                      <ScreenEmpty icon={<Globe2 size={20} />} title={emptyMapTitle} description={emptyMapDesc} className="min-h-[190px]" />
                    </div>
                  </div>
                ) : null}

                {/* 图例 */}
                <div
                  className="absolute bottom-3 left-3 z-10 flex items-center gap-3 rounded-sm border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_82%,transparent)] px-2.5 py-1.5 text-[11px] text-ink-3 backdrop-blur"
                  data-zoom-pan-ignore
                  data-zoom-pan-wheel-ignore
                  onClick={(e) => e.stopPropagation()}
                >
                  {(Object.keys(THREAT_META) as ThreatTone[]).map((t) => (
                    <span key={t} className="inline-flex items-center gap-1.5">
                      <span className="h-2 w-2 rounded-full" style={{ background: THREAT_META[t].color }} aria-hidden />
                      {THREAT_META[t].label}
                    </span>
                  ))}
                  <span className="h-3 w-px bg-line-1" aria-hidden />
                  <span className="inline-flex items-center gap-1.5" data-testid="geo-legend-threat-arc">
                    <svg width="22" height="8" viewBox="0 0 22 8" aria-hidden>
                      <path d="M1 6 Q 11 -1 21 6" fill="none" stroke="var(--tj-cinnabar-500)" strokeWidth="1.4" strokeDasharray="4 3" />
                    </svg>
                    攻击/可疑弧线
                  </span>
                  <span className="inline-flex items-center gap-1.5" data-testid="geo-legend-normal-arc">
                    <svg width="22" height="8" viewBox="0 0 22 8" aria-hidden>
                      <path d="M1 6 Q 11 -1 21 6" fill="none" stroke="var(--tj-cyan-500)" strokeWidth="1" strokeOpacity="0.45" />
                    </svg>
                    正常流量
                  </span>
                </div>

                {/* 实时攻击流聚焦卡片 */}
                {focusArc ? (
                  <div
                    className="absolute bottom-3 right-3 z-10 w-[300px] rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_90%,transparent)] p-2.5 backdrop-blur-md"
                    data-testid="geo-focus-arc"
                    data-zoom-pan-ignore
                    data-zoom-pan-wheel-ignore
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.2em] text-ink-4">
                        <Radio size={11} className={focusArc.tone === 'normal' ? 'text-cyan-400' : 'text-cinnabar-500'} aria-hidden />
                        {focusArc.tone === 'normal' ? '实时流量' : '实时威胁流'}
                      </span>
                      {pinnedArcKey === focusArc.key ? (
                        <button
                          type="button"
                          onClick={() => setPinnedArcKey(null)}
                          className="text-[10px] text-cyan-400 hover:underline focus-visible:outline-none"
                        >
                          恢复轮播
                        </button>
                      ) : reduced ? (
                        <span className="text-[10px] text-ink-4">按流量聚焦</span>
                      ) : autoCycle ? (
                        <span className="text-[10px] text-ink-4">自动轮播</span>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setAutoCycle(true)}
                          className="text-[10px] text-cyan-400 hover:underline focus-visible:outline-none"
                          data-testid="geo-resume-carousel"
                        >
                          继续轮播
                        </button>
                      )}
                    </div>
                    <div className="mt-1.5 flex items-center gap-1.5 text-[13px] text-ink-1">
                      <span className="min-w-0 flex-1 truncate" title={countryName(focusArc.arc.src_country)}>
                        {countryName(focusArc.arc.src_country)}
                      </span>
                      <ArrowRight size={13} className="shrink-0 text-cyan-400" aria-hidden />
                      <span className="min-w-0 flex-1 truncate" title={countryName(focusArc.arc.dst_country)}>
                        {countryName(focusArc.arc.dst_country)}
                      </span>
                      {focusArc.arc.severity ? (
                        <SeverityBadge severity={focusArc.arc.severity} size="sm" className="shrink-0" />
                      ) : (
                        <span className="shrink-0 rounded-sm px-1.5 py-0.5 text-[10px]" style={{ color: focusArc.color, border: '1px solid color-mix(in srgb, ' + focusArc.color + ' 40%, transparent)' }}>
                          {THREAT_META[focusArc.tone].label}
                        </span>
                      )}
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 font-mono text-[11px] text-ink-3">
                      <span className="min-w-0 flex-1 truncate" title={focusArc.arc.src_ip}>{focusArc.arc.src_ip}</span>
                      <ArrowRight size={10} className="shrink-0 text-ink-4" aria-hidden />
                      <span className="min-w-0 flex-1 truncate" title={focusArc.arc.dst_ip}>{focusArc.arc.dst_ip}</span>
                    </div>
                    <div className="mt-1.5 flex items-center gap-3 text-[11px] text-ink-4">
                      <span>
                        流量 <span className="tj-nums font-mono text-ink-2">{formatBytes(focusArc.arc.bytes)}</span>
                      </span>
                      <span>
                        会话 <span className="tj-nums font-mono text-ink-2">{formatNumber(focusArc.arc.flows)}</span>
                      </span>
                      {focusArc.arc.severity || (focusArc.arc.alert_count ?? 0) > 0 ? (
                        focusArc.arc.alert_count ? (
                          <span className="ml-auto">
                            告警 <span className="tj-nums font-mono text-ink-2">{formatNumber(focusArc.arc.alert_count)}</span>
                          </span>
                        ) : null
                      ) : (
                        <span className="ml-auto inline-flex items-center gap-1" style={{ color: focusArc.color }}>
                          <span className="h-1.5 w-1.5 rounded-full" style={{ background: focusArc.color }} aria-hidden />
                          未涉警
                        </span>
                      )}
                    </div>
                    {(focusArc.arc.attack_types ?? []).length > 0 ? (
                      <div className="mt-1 truncate text-[10px] text-ink-3" title={(focusArc.arc.attack_types ?? []).join('、')}>
                        攻击类型：{(focusArc.arc.attack_types ?? []).slice(0, 3).join('、')}
                      </div>
                    ) : null}
                  </div>
                ) : null}

                {/* 选中点位详情卡片 */}
                {selectedPoint ? (
                  <div
                    className="absolute right-3 top-3 z-20 w-[292px] rounded-md border border-[color-mix(in_srgb,var(--tj-cyan-500)_28%,transparent)] bg-[color-mix(in_srgb,var(--tj-bg-1)_92%,transparent)] p-3 shadow-[0_18px_40px_-20px_var(--tj-shadow-color)] backdrop-blur-md"
                    data-testid="geo-point-detail"
                    onClick={(e) => e.stopPropagation()}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="break-all font-mono text-[13px] font-medium text-ink-1">{selectedPoint.ip}</div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <ScreenBadge tone={pointTone(selectedPoint) === 'malicious' ? 'danger' : pointTone(selectedPoint) === 'suspicious' ? 'gold' : 'cyan'}>
                            {THREAT_META[pointTone(selectedPoint)].label}
                          </ScreenBadge>
                          {isInternalPoint(selectedPoint) ? (
                            <ScreenBadge tone="muted">内部网络</ScreenBadge>
                          ) : (
                            <ScreenBadge tone="muted">
                              {countryNameZh(selectedPoint.country_code) ?? ccLabel(selectedPoint.country_code)}
                            </ScreenBadge>
                          )}
                          {!hasPointCoords(selectedPoint) && !isInternalPoint(selectedPoint) ? (
                            <ScreenBadge tone="gold" dot>未知位置</ScreenBadge>
                          ) : null}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => setSelectedIp(null)}
                        aria-label="关闭点位详情"
                        title="关闭"
                        className="flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500"
                      >
                        <X size={13} aria-hidden />
                      </button>
                    </div>

                    <dl className="mt-2.5 grid grid-cols-[64px_minmax(0,1fr)] gap-x-2 gap-y-1.5 rounded-md border border-line-1 bg-bg-2/60 p-2.5 text-caption">
                      <dt className="text-ink-4">位置</dt>
                      <dd className="min-w-0 break-words text-ink-1">{selectedLocationText(selectedPoint)}</dd>
                      <dt className="text-ink-4">ASN / 组织</dt>
                      <dd className="min-w-0 break-words text-ink-2">
                        {selectedPoint.asn || selectedPoint.as_org ? (
                          <>
                            {selectedPoint.asn ? <span className="font-mono text-ink-1">{selectedPoint.asn}</span> : null}
                            {selectedPoint.asn && selectedPoint.as_org ? ' · ' : ''}
                            {selectedPoint.as_org || ''}
                          </>
                        ) : (
                          '—'
                        )}
                      </dd>
                      <dt className="text-ink-4">流量</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatBytes(selectedPoint.bytes)}</dd>
                      <dt className="text-ink-4">会话数</dt>
                      <dd className="tj-nums font-mono text-ink-1">{formatNumber(selectedPoint.flows)}</dd>
                      <dt className="text-ink-4">相关告警</dt>
                      <dd className={cn('tj-nums font-mono', selectedPoint.alerts > 0 ? 'text-cinnabar-500' : 'text-ink-1')}>
                        {formatNumber(selectedPoint.alerts)}
                      </dd>
                    </dl>

                    {selectedPoint.top_attack_types && selectedPoint.top_attack_types.length > 0 ? (
                      <div className="mt-2.5">
                        <div className="mb-1 text-[10px] uppercase tracking-[0.16em] text-ink-4">主要攻击类型</div>
                        <div className="flex flex-wrap gap-1">
                          {selectedPoint.top_attack_types.slice(0, 4).map((t) => (
                            <span key={t} className="rounded-sm border border-line-1 bg-bg-2 px-1.5 py-0.5 text-[10px] text-ink-3">
                              {t}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    <div className="mt-3">
                      <Button
                        variant="primary"
                        size="sm"
                        icon={<Search size={13} aria-hidden />}
                        onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${selectedPoint.ip}`)}`)}
                        className="w-full"
                      >
                        检索该 IP 的全流量
                      </Button>
                    </div>
                  </div>
                ) : null}
              </div>

              {/* 面板底栏：数据来源与范围说明 */}
              <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1 border-t border-line-1/60 px-4 py-2 text-[11px] text-ink-4">
                <span className="inline-flex items-center gap-1.5">
                  <span
                    className="h-1.5 w-1.5 rounded-full"
                    style={{ background: isDemo || geoipMissing ? 'var(--tj-gold-500)' : 'var(--tj-ok)' }}
                    aria-hidden
                  />
                  数据源：{isDemo
                    ? '演示 GeoIP 数据集（demo_seed）'
                    : (isReleaseEdition && rawDemoSource)
                      ? '内置离线地理数据集'
                      : geoSource === 'db'
                        ? `GeoIP 数据库匹配${geoip?.version ? '（' + geoip.version + '）' : ''}`
                        : geoipAvailable
                          ? `${geoip?.source === 'upgrade' ? '联网升级数据集' : '内置离线库'}${geoip?.version ? '（' + geoip.version + '）' : ''}${geoip?.record_count ? ' · ' + formatNumber(geoip.record_count) + ' 条' : ''}`
                          : '未配置（GeoIP 缺失）'}
                </span>
                <span>内网资产 {formatNumber(internalCount)} 个不参与落点</span>
                <span>未定位公网 IP {formatNumber(unknownPoints.length)} 个</span>
                {data?.generated_at ? <span>生成于 {formatRelativeTime(data.generated_at)}</span> : null}
                <span className="ml-auto inline-flex items-center gap-1.5 text-ink-4/80">离线矢量底图 · 无外网依赖</span>
              </div>
            </>
          )}
        </ScreenPanel>

        {/* 右栏：实时攻击流 / 国家排行 / 未知位置 */}
        <div className="col-span-1 flex min-h-0 flex-col gap-3 xl:col-span-3">
          <ScreenPanel
            title="实时攻击流"
            eyebrow="LIVE ATTACK STREAM"
            tone="danger"
            className="shrink-0"
            bodyClassName="tj-screen-scroll max-h-[212px] min-h-[148px] overflow-y-auto px-2.5 pb-2.5"
            actions={<ScreenBadge tone="danger" dot>实时</ScreenBadge>}
            data-testid="geo-attack-stream"
          >
            {loading ? (
              <ScreenSkeleton rows={4} />
            ) : arcs.length === 0 ? (
              <ScreenEmpty
                icon={<Radio size={18} />}
                title="暂无攻击弧线"
                description="当前时间窗内没有可定位的公网到公网流量；内网与未定位 IP 不参与弧线绘制。"
                className="min-h-[120px]"
              />
            ) : (
              <ul className="flex flex-col gap-1">
                {arcs.slice(0, 6).map(({ key, arc, color }) => {
                  const active = key === focusKey;
                  return (
                    <li key={key}>
                      <button
                        type="button"
                        onClick={() => togglePinnedArc(key)}
                        aria-pressed={pinnedArcKey === key}
                        title={pinnedArcKey === key ? '点击恢复自动轮播' : '点击锁定该攻击弧线'}
                        className={cn(
                          'flex w-full items-center gap-2 rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                          active && 'bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_9%,transparent)]',
                        )}
                      >
                        <span
                          className="h-2 w-2 shrink-0 rounded-full"
                          style={{ background: color, boxShadow: active ? `0 0 0 3px color-mix(in srgb, ${color} 24%, transparent)` : undefined }}
                          aria-hidden
                        />
                        <span className="min-w-0 flex-1">
                          <span className="flex items-center justify-between gap-2">
                            <span className="flex min-w-0 items-center gap-1 truncate text-[12px] text-ink-1">
                              <span className="truncate">{countryName(arc.src_country)}</span>
                              <span className="shrink-0 text-cyan-400">→</span>
                              <span className="truncate">{countryName(arc.dst_country)}</span>
                            </span>
                            <span className="tj-nums shrink-0 font-mono text-[11px] text-ink-2">{formatBytes(arc.bytes)}</span>
                          </span>
                          <span className="mt-0.5 flex items-center justify-between gap-2 font-mono text-[10px] text-ink-4">
                            <span className="min-w-0 truncate">{arc.src_ip} → {arc.dst_ip}</span>
                            <span className="shrink-0">{formatNumber(arc.flows)} 会话</span>
                          </span>
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </ScreenPanel>

          <ScreenPanel
            title="国家 / 地区排行"
            eyebrow="TOP COUNTRIES"
            subtitle="按流量"
            tone="gold"
            className="min-h-0 flex-1"
            bodyClassName="tj-screen-scroll min-h-0 flex-1 overflow-y-auto px-3 pb-2.5"
            actions={<ScreenBadge tone="gold">{formatNumber(countries.length)}</ScreenBadge>}
            data-testid="geo-country-list"
          >
            {loading ? (
              <ScreenSkeleton rows={6} />
            ) : countries.length === 0 ? (
              <ScreenEmpty
                icon={<Globe2 size={18} />}
                title="暂无国家流量统计"
                description="仅统计已定位的公网 IP；内网与未知归属 IP 不计入国家排行。"
                className="min-h-[150px]"
              />
            ) : (
              (() => {
                const maxBytes = Math.max(1, ...countries.map((c) => c.bytes));
                return (
                  <ul className="flex flex-col gap-1">
                    {countries.slice(0, 12).map((c, idx) => {
                      const code = ccLabel(c.country_code);
                      const target = firstPointByCountry.get(code);
                      const selected = Boolean(target && selectedIp === target.ip);
                      const pct = Math.max(2, Math.round((c.bytes / maxBytes) * 100));
                      return (
                        <li key={`${code}-${idx}`}>
                          <button
                            type="button"
                            disabled={!target}
                            onClick={() => target && setSelectedIp(target.ip)}
                            title={target ? `定位到 ${target.ip}` : '当前无已定位点位'}
                            className={cn(
                              'group w-full rounded-sm px-1.5 py-1.5 text-left transition-colors hover:bg-bg-3/60 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500 disabled:cursor-default disabled:hover:bg-transparent',
                              selected && 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)]',
                            )}
                          >
                            <span className="flex items-center gap-2">
                              <span className="tj-nums w-4 shrink-0 font-mono text-[10px] text-ink-4">{String(idx + 1).padStart(2, '0')}</span>
                              <span className="shrink-0 rounded-sm border border-line-1 bg-bg-3/70 px-1 py-px font-mono text-[10px] text-cyan-400">{code}</span>
                              <span className="min-w-0 flex-1 truncate text-[12px] text-ink-1" title={countryName(c.country_code)}>
                                {countryName(c.country_code)}
                              </span>
                              <span className="tj-nums shrink-0 font-mono text-[11px] text-ink-1">{formatBytes(c.bytes)}</span>
                            </span>
                            <span className="mt-1 flex items-center gap-2 pl-6">
                              <span className="h-1 min-w-0 flex-1 overflow-hidden rounded-full bg-bg-3">
                                <span
                                  className="block h-full rounded-full"
                                  style={{ width: `${pct}%`, background: 'linear-gradient(90deg, color-mix(in srgb, var(--tj-cyan-500) 45%, transparent), var(--tj-gold-500))' }}
                                />
                              </span>
                              <span className="tj-nums shrink-0 text-[10px] text-ink-4">会话 {formatNumber(c.flows)}</span>
                              {c.alerts > 0 ? (
                                <span className="tj-nums shrink-0 text-[10px] text-cinnabar-500">告警 {formatNumber(c.alerts)}</span>
                              ) : null}
                            </span>
                          </button>
                        </li>
                      );
                    })}
                  </ul>
                );
              })()
            )}
          </ScreenPanel>

          <ScreenPanel
            title="未知位置"
            eyebrow="UNLOCATED"
            subtitle="GeoIP 未命中公网 IP / 内网汇总"
            className="shrink-0"
            bodyClassName="tj-screen-scroll max-h-[136px] overflow-y-auto px-3 pb-2.5"
            actions={<ScreenBadge tone={unknownPoints.length > 0 || geoSource === 'none' ? 'gold' : 'muted'}>{formatNumber(unknownPoints.length)}</ScreenBadge>}
            data-testid="geo-unknown-panel"
          >
            {loading ? (
              <ScreenSkeleton rows={2} />
            ) : (
              <div className="flex flex-col gap-1.5">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-4">
                  <span>内网资产 {formatNumber(internalCount)} 个（不落图）</span>
                  {geoSource === 'none' ? <span className="text-gold-500">未配置 GeoIP 数据库</span> : null}
                </div>
                {unknownPoints.length === 0 ? (
                  <div className="flex items-center gap-1.5 py-1 text-[11px] text-ink-3">
                    <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden />
                    全部公网 IP 均已定位
                  </div>
                ) : (
                  <ul className="flex flex-col gap-0.5">
                    {unknownPoints.slice(0, 20).map((p) => (
                      <li key={p.ip}>
                        <button
                          type="button"
                          onClick={() => setSelectedIp(p.ip)}
                          className={cn(
                            'flex w-full items-center gap-2 rounded-sm px-1.5 py-1 text-left transition-colors hover:bg-bg-3/70 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-cyan-500',
                            selectedIp === p.ip && 'bg-[color-mix(in_srgb,var(--tj-gold-500)_12%,transparent)]',
                          )}
                        >
                          <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-ink-2">{p.ip}</span>
                          <span className="shrink-0 rounded-sm border border-line-1 px-1 py-px text-[10px] text-gold-500">未知</span>
                          <span className="tj-nums shrink-0 font-mono text-[10px] text-ink-4">{formatBytes(p.bytes)}</span>
                          {p.alerts > 0 ? (
                            <span className="tj-nums shrink-0 font-mono text-[10px] text-cinnabar-500">告警 {p.alerts}</span>
                          ) : null}
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </ScreenPanel>
        </div>
      </div>
    </div>
  );
}
