import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Maximize2, Minimize2, Radio, RefreshCw, Volume2, VolumeX } from 'lucide-react';
import { CompassMark } from '@/components/BrandMark';
import { Button } from '@/components/ui/Button';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAlertCenterData } from '@/hooks/useAlertsCenter';
import { useWsConnection, useWsStatus } from '@/realtime/hooks';
import type { WsIssue, WsStatus } from '@/realtime/ws';
import { cn } from '@/lib/cn';
import { formatDate, formatTime } from '@/lib/format';
import { APP_VERSION } from '@/lib/version';
import { findRoute, resolveActiveNav, screenNavRoutes } from '@/app/routes';
import { normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { useSystemInfo } from '@/hooks/useSystemInfo';
import { useScreenTts } from '@/pages/screen/hooks';
import { shouldScreenSoftRefresh } from '@/pages/screen/realtime';
import { ScreenRealtimeStatusBar } from '@/pages/screen/components/RealtimeStatusBar';
import { UpdateNoticeChip } from '@/components/UpdateNotice';
import '@/pages/screen/screen.css';
import '@/pages/screen/screenF26.css';
import '@/pages/screen/screenFooter.css';

/** 软刷新间隔（15s）：失效 ['screen' | 'stats' | 'alerts' | 'incidents' | 'dashboard'] 前缀的查询 */
export const SCREEN_REFRESH_MS = 15_000;
export const SCREEN_REFRESH_PREFIXES = ['screen', 'stats', 'alerts', 'incidents', 'dashboard'];
export const SCREEN_ZOOM_MIN = 1;
export const SCREEN_ZOOM_MAX = 2.2;
export const SCREEN_ZOOM_STEP = 0.1;

export function clampScreenZoom(value: number): number {
  if (!Number.isFinite(value)) return 1;
  return Math.round(Math.min(SCREEN_ZOOM_MAX, Math.max(SCREEN_ZOOM_MIN, value)) * 100) / 100;
}

/**
 * 页面本身或滚轮事件路径上的容器还能沿滚轮方向滚动时，把滚轮留给原生滚动，
 * 不把它改成大屏缩放。只在到达滚轮缩放容器（boundary）前检查已渲染的祖先，
 * 因 hidden/clip 或已到边界而无法继续滚动的容器不算可消费。
 */
export function canScrollWheelTarget(
  target: EventTarget | null,
  deltaY: number,
  boundary: HTMLElement,
): boolean {
  if (!Number.isFinite(deltaY) || deltaY === 0) return false;
  let node: Element | null = target instanceof Element ? target : null;
  while (node) {
    if (node instanceof HTMLElement && node.scrollHeight > node.clientHeight + 1) {
      const overflowY = window.getComputedStyle(node).overflowY;
      if (overflowY === 'auto' || overflowY === 'scroll') {
        const canMove = deltaY > 0
          ? node.scrollTop + node.clientHeight < node.scrollHeight - 1
          : node.scrollTop > 1;
        if (canMove) return true;
      }
    }
    if (node === boundary) break;
    node = node.parentElement;
  }
  return false;
}

function useNow(intervalMs = 1000): Date {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs]);
  return now;
}

function weekdayLabel(date: Date): string {
  try {
    return new Intl.DateTimeFormat('zh-CN', { weekday: 'long' }).format(date);
  } catch {
    return '';
  }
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
      /* 全屏不可用（如无用户手势/iframe 受限）时静默忽略 */
    }
  };
  return [isFullscreen, toggle];
}

const WS_FOOTER: Record<string, { label: string; dot: string; text: string }> = {
  connected: { label: '实时通道正常', dot: 'bg-ok', text: 'text-ok' },
  connecting: { label: '实时通道连接中', dot: 'bg-warn animate-dot-pulse', text: 'text-warn' },
  reconnecting: { label: '实时通道重连中', dot: 'bg-warn animate-dot-pulse', text: 'text-warn' },
  disconnected: { label: '实时通道已断开', dot: 'bg-cinnabar-500 animate-dot-pulse', text: 'text-cinnabar-400' },
  idle: { label: '实时通道离线', dot: 'bg-ink-4', text: 'text-ink-4' },
};

const WS_ISSUE_TEXT: Record<string, string> = {
  ticket: '实时推送降级：无法获取连接票据，正在重试；轮询保持可用',
  auth: '实时推送降级：登录状态失效，请重新登录；轮询保持可用',
  connection: '实时推送降级：实时通道中断，正在重试；轮询保持可用',
};

/** 非 connected 时解释真实推送降级原因；轮询仍由各页查询策略维持。 */
export function ScreenWsIssue({ status, issue }: { status: WsStatus; issue: WsIssue }) {
  if (status === 'connected' || !issue) return null;
  return (
    <div data-testid="screen-ws-issue" role="alert" title="实时推送不可用时会自动指数退避重试，页面轮询仍保持数据更新"
      className="tj-screen-ws-issue shrink-0 truncate text-[11px] text-warn">
      {WS_ISSUE_TEXT[issue]}
    </div>
  );
}

/**
 * 态势大屏布局：弹性填满视口（100vw × 100dvh），随容器重排而非固定画布缩放。
 * 顶栏（品牌 / 四屏切换 / 时钟 / 示警总数 / 全屏 / 返回控制台）与底栏
 * （数据同步、WS 状态、最新告警滚动）使用 clamp() 自适应；窄屏/矮屏由
 * screen.css 的媒体查询进一步收起次要信息。
 * 路由切换 200ms 淡入；每 15s 软刷新；大屏不出现滚动条。
 */
export default function ScreenLayout() {
  const location = useLocation();
  const { pathname } = location;
  const route = findRoute(pathname);
  const activeNav = resolveActiveNav(pathname);
  useDocumentTitle(route?.title ?? '态势大屏');

  const now = useNow(1000);
  const wsStatus = useWsStatus();
  const ws = WS_FOOTER[wsStatus] ?? WS_FOOTER.idle;
  const wsConnection = useWsConnection();
  const [isFullscreen, toggleFullscreen] = useFullscreen();

  const queryClient = useQueryClient();
  const alerts = useAlertCenterData();
  const { demoMode } = useSystemInfo();
  const tts = useScreenTts();
  const alertTotal = typeof alerts.data?.total === 'number' ? alerts.data.total : null;
  const latestAlerts = alerts.data?.items ?? [];

  // 15s 软刷新（页面隐藏时跳过；WS 事件由各页面自行订阅做局部更新）
  const [syncing, setSyncing] = useState(false);
  const [lastSyncAt, setLastSyncAt] = useState<Date | null>(() => new Date());

  // 大屏内容滚轮缩放：以鼠标位置为缩放中心；地图/拓扑/攻击链等已自行处理滚轮的
  // 区域会 preventDefault 或带 data-zoom-pan-ignore，这里不重复缩放。
  const [zoom, setZoom] = useState(1);
  const [zoomOrigin, setZoomOrigin] = useState({ x: 50, y: 50 });
  const zoomAreaRef = useRef<HTMLDivElement | null>(null);
  useEffect(() => {
    setZoom(1);
    setZoomOrigin({ x: 50, y: 50 });
  }, [pathname]);
  useEffect(() => {
    const el = zoomAreaRef.current;
    if (!el) return undefined;
    const onWheel = (e: WheelEvent) => {
      if (e.defaultPrevented || e.ctrlKey) return;
      const target = e.target as Element | null;
      if (target && typeof target.closest === 'function' && target.closest('[data-zoom-pan-ignore], [data-zoom-pan-wheel-ignore]')) {
        return;
      }
      if (!Number.isFinite(e.deltaY) || e.deltaY === 0) return;
      // 窄屏/矮屏页面是原生纵向滚动区域：优先滚动内容，到边界后才回到大屏缩放。
      if (canScrollWheelTarget(e.target, e.deltaY, el)) return;
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const x = rect.width > 0 ? Math.min(100, Math.max(0, ((e.clientX - rect.left) / rect.width) * 100)) : 50;
      const y = rect.height > 0 ? Math.min(100, Math.max(0, ((e.clientY - rect.top) / rect.height) * 100)) : 50;
      setZoomOrigin({ x, y });
      setZoom((z) => clampScreenZoom(z + (e.deltaY < 0 ? SCREEN_ZOOM_STEP : -SCREEN_ZOOM_STEP)));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, []);
  const resetZoom = useCallback(() => {
    setZoom(1);
    setZoomOrigin({ x: 50, y: 50 });
  }, []);
  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      if (document.visibilityState === 'hidden') return;
      setSyncing(true);
      try {
        await queryClient.invalidateQueries({
          // 地理态势自行合并轮询与 WS 刷新（GeoPage 有最小刷新间隔与单飞去重）；
          // 15s 通用软刷新不得绕过它的预算，否则 WS/软刷新/轮询叠加成刷新风暴。
          predicate: (q) => shouldScreenSoftRefresh(q.queryKey, SCREEN_REFRESH_PREFIXES)
            && !(q.queryKey[0] === 'screen' && q.queryKey[1] === 'geo'),
        });
      } finally {
        if (!cancelled) {
          setSyncing(false);
          setLastSyncAt(new Date());
        }
      }
    };
    const id = window.setInterval(() => void tick(), SCREEN_REFRESH_MS);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, [queryClient]);

  // 大屏期间锁定 dataset.page
  useEffect(() => {
    const prev = document.documentElement.dataset.page;
    document.documentElement.dataset.page = 'screen';
    return () => {
      if (prev === undefined) delete document.documentElement.dataset.page;
      else document.documentElement.dataset.page = prev;
    };
  }, []);

  const tickerText = (alert: (typeof latestAlerts)[number]) => {
    const sev = normalizeSeverity(alert.severity);
    const routeText = alert.src_ip || alert.dst_ip ? `${alert.src_ip ?? '—'} → ${alert.dst_ip ?? '—'}` : alert.alert_uid;
    return `[${severityLabel(sev)}] ${alert.title} · ${routeText}`;
  };
  const tickerItems = latestAlerts.slice(0, 8);

  return (
    <div
      className="tj-screen-root fixed inset-0 flex select-none flex-col overflow-hidden bg-bg-0 text-ink-2"
      style={{ width: '100vw', height: '100dvh' }}
      data-testid="screen-layout"
    >
        {/* 背景：径向天青辉光 + 48px 淡网格 + 暗角 */}
        <div className="pointer-events-none absolute inset-0 tj-grid-bg opacity-70" aria-hidden />
        <div
          className="pointer-events-none absolute inset-x-0 top-0 h-[460px]"
          style={{ background: 'radial-gradient(ellipse 70% 100% at 50% 0%, color-mix(in srgb, var(--tj-cyan-500) 18%, transparent), transparent 70%)' }}
          aria-hidden
        />
      <div className="pointer-events-none absolute inset-0" style={{ background: 'radial-gradient(ellipse at center, transparent 55%, color-mix(in srgb, var(--tj-bg-0) 55%, transparent) 100%)' }} aria-hidden />
        {/* 四角鎏金描角 */}
        <div className="tj-corners pointer-events-none absolute inset-3 z-20" aria-hidden>
          <span className="tj-corner-tr" />
          <span className="tj-corner-bl" />
        </div>

        <div className="relative z-10 flex min-h-0 flex-1 flex-col">
          {/* 顶栏 */}
          <header className="tj-screen-header flex shrink-0 items-center gap-[clamp(8px,1.5vw,24px)] border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_72%,transparent)] px-[clamp(12px,2vw,40px)]">
            <Link to="/dashboard" className="tj-screen-brand flex shrink-0 items-center gap-[clamp(8px,1vw,14px)] rounded-sm focus-visible:outline-none" title="返回控制台" aria-label="溯澜 NDR · 返回控制台">
              <CompassMark size={40} />
              <div className="min-w-0">
                <div className="flex items-baseline gap-3">
                  <span className="font-display text-[30px] font-semibold leading-none tracking-[0.18em] text-ink-1">
                    溯澜
                    <span className="ml-2 font-mono text-[14px] font-medium tracking-[0.34em] text-cyan-400">NDR</span>
                  </span>
                </div>
                <div className="tj-screen-brand-sub mt-2 font-mono text-[10px] tracking-[0.3em] text-ink-4">SULAN · REAL-TIME SITUATION AWARENESS</div>
              </div>
            </Link>

            <nav className="tj-screen-nav mx-auto flex h-full items-stretch gap-1" aria-label="大屏切换">
              {screenNavRoutes.map((r, i) => {
                const active = activeNav?.path === r.path;
                return (
                  <Link
                    key={r.path}
                    to={r.path}
                    aria-current={active ? 'page' : undefined}
                    className={cn(
                      'tj-screen-nav-link relative flex items-center gap-2.5 px-[clamp(8px,1.4vw,20px)] text-screen-h2 tracking-[0.08em] transition-colors focus-visible:outline-none',
                      active ? 'text-ink-1' : 'text-ink-3 hover:text-ink-2',
                    )}
                  >
                    <span className={cn('tj-screen-nav-num font-mono text-[12px] tracking-[0.12em]', active ? 'text-cyan-400' : 'text-ink-4')}>
                      {String(i + 1).padStart(2, '0')}
                    </span>
                    <span className={cn('font-display', active && 'font-semibold')}>{r.title}</span>
                    {active && (
                      <span className="absolute inset-x-4 bottom-0 h-[3px] rounded-t-full bg-cyan-500 shadow-[0_0_14px_var(--tj-cyan-500)]" aria-hidden />
                    )}
                  </Link>
                );
              })}
            </nav>

            <div className="tj-screen-actions flex shrink-0 items-center gap-[clamp(8px,1.2vw,20px)]">
              <div className="tj-screen-clock text-right" aria-label="当前时间">
                <div className="tj-nums font-mono text-[26px] font-medium leading-none tracking-[0.06em] text-ink-1">{formatTime(now)}</div>
                <div className="mt-1.5 font-mono text-[11px] tracking-[0.12em] text-ink-4">
                  {formatDate(now)} · {weekdayLabel(now)}
                </div>
              </div>
              <div
                className="tj-screen-alert min-w-[76px] rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_10%,transparent)] px-[clamp(6px,0.8vw,14px)] py-1.5 text-right"
                title="告警总数（GET /alerts total）"
              >
                <div className="text-[11px] tracking-[0.22em] text-ink-3">示警总数</div>
                <div className="tj-nums font-mono text-[24px] font-semibold leading-tight text-cinnabar-400">
                  {alertTotal === null ? '—' : alertTotal.toLocaleString('zh-CN')}
                </div>
              </div>
              <UpdateNoticeChip />
              <button
                type="button"
                onClick={tts.toggle}
                disabled={!tts.supported || !tts.available}
                aria-pressed={tts.enabled}
                aria-label={tts.enabled ? '关闭语音播报' : '开启语音播报'}
                title={
                  !tts.supported
                    ? '当前浏览器不支持语音合成'
                    : !tts.available
                      ? '语音播报未在系统设置中启用'
                      : tts.enabled
                        ? tts.speaking
                          ? '正在播报 · 点击关闭语音播报'
                          : '语音播报已开启 · 点击关闭'
                        : '语音播报已关闭 · 点击开启（仅播报新广播，不回放历史）'
                }
                data-testid="screen-tts-toggle"
                className={cn(
                  'tj-screen-tts relative flex h-9 items-center gap-1.5 rounded-md border px-2.5 text-caption transition-colors focus-visible:outline-none disabled:cursor-not-allowed disabled:text-ink-4',
                  tts.enabled
                    ? 'border-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-cyan-500)_12%,transparent)] text-cyan-400'
                    : 'border-line-1 text-ink-3 hover:border-line-2 hover:text-ink-1',
                )}
              >
                {tts.enabled ? <Volume2 size={16} aria-hidden /> : <VolumeX size={16} aria-hidden />}
                <span>语音播报</span>
                {tts.speaking ? (
                  <span className="tj-live-dot ml-0.5 h-1.5 w-1.5 rounded-full bg-cyan-400" aria-hidden />
                ) : null}
              </button>
              <button
                type="button"
                onClick={toggleFullscreen}
                className="tj-screen-fullscreen flex h-9 w-9 items-center justify-center rounded-md border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                aria-label={isFullscreen ? '退出全屏' : '进入全屏'}
                title={isFullscreen ? '退出全屏' : '进入全屏'}
              >
                {isFullscreen ? <Minimize2 size={16} aria-hidden /> : <Maximize2 size={16} aria-hidden />}
              </button>
              <span className="tj-screen-return">
              <Button variant="secondary" size="md" icon={<ArrowLeft size={14} />} onClick={() => { window.location.assign('/dashboard'); }}>
                返回控制台
              </Button>
              </span>
            </div>
          </header>

          {/* 内容区：路由切换 200ms 淡入；鼠标滚轮缩放（地图/拓扑/攻击链保留各自滚轮缩放） */}
          <div ref={zoomAreaRef} className="tj-screen-zoom-area relative min-h-0 flex-1 overflow-hidden">
            <div
              key={pathname}
              data-testid="screen-zoom-content"
              data-zoom-level={zoom}
              className="tj-screen-content absolute inset-0 animate-tj-fade-in overflow-hidden px-[clamp(12px,2vw,40px)] py-[clamp(8px,1.5vh,24px)]"
              style={zoom !== 1 ? { transform: `scale(${zoom})`, transformOrigin: `${zoomOrigin.x}% ${zoomOrigin.y}%` } : undefined}
            >
              <Outlet />
            </div>
          </div>

          {/* 底栏 40px */}
          <footer className="tj-screen-footer flex h-[clamp(30px,4.5vh,40px)] shrink-0 items-center gap-[clamp(8px,1.2vw,16px)] border-t border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_72%,transparent)] px-[clamp(12px,2vw,40px)] text-screen-small">
            <div className="tj-screen-footer-sync flex shrink-0 items-center gap-2 text-ink-3">
              <RefreshCw size={13} className={cn('text-cyan-400', syncing && 'animate-spin')} aria-hidden />
              <span>
                数据同步 <span className="font-mono text-ink-2">15s</span>
              </span>
              <span className="text-ink-4" aria-hidden>·</span>
              <span>
                上次更新 <span className="tj-nums font-mono text-ink-2">{lastSyncAt ? formatTime(lastSyncAt) : '—'}</span>
              </span>
            </div>
            <div className="tj-screen-footer-ws flex shrink-0 items-center gap-2" role="status" aria-label={`实时连接：${ws.label}`}>
              <span className={cn('h-2 w-2 rounded-full', ws.dot)} aria-hidden />
              <span className={ws.text}>{ws.label}</span>
            </div>
            <ScreenWsIssue status={wsStatus} issue={wsConnection.issue} />
            <ScreenRealtimeStatusBar />
            <div className="tj-screen-footer-ticker flex min-w-0 flex-1 items-center gap-3 overflow-hidden">
              <span className="flex shrink-0 items-center gap-1.5 text-cyan-400">
                <Radio size={13} aria-hidden /> 最新告警
              </span>
              <div className="relative min-w-0 flex-1 overflow-hidden">
                {tickerItems.length > 0 ? (
                  <div className="tj-marquee-track" title="悬停暂停">
                    {[0, 1].map((copy) => (
                      <div key={copy} className="flex shrink-0 gap-12 pr-12" aria-hidden={copy === 1 ? true : undefined}>
                        {tickerItems.map((a) => (
                          <span key={`${copy}-${a.id}`} className="text-ink-2">
                            {tickerText(a)}
                          </span>
                        ))}
                      </div>
                    ))}
                  </div>
                ) : (
                  <span className="text-ink-4">{alerts.isError ? '告警数据暂不可用' : '暂无最新告警'}</span>
                )}
              </div>
            </div>
            <div className="tj-screen-footer-meta flex shrink-0 items-center gap-3 font-mono text-[11px] tracking-[0.12em]">
              <span
                data-testid="screen-mode-badge"
                title={demoMode ? '演示模式：后端处于演示/合成数据模式（NDR_DEMO_MODE）' : '实时模式：数据来自真实采集与检测管线'}
                className={cn(
                  'inline-flex h-6 items-center gap-1.5 rounded-sm border px-2',
                  demoMode
                    ? 'border-[color-mix(in_srgb,var(--tj-gold-500)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_10%,transparent)] text-gold-500'
                    : 'border-[color-mix(in_srgb,var(--tj-ok)_42%,transparent)] bg-[color-mix(in_srgb,var(--tj-ok)_10%,transparent)] text-ok',
                )}
              >
                <span className={cn('h-1.5 w-1.5 rounded-full', demoMode ? 'bg-gold-500' : 'bg-ok')} aria-hidden />
                {demoMode ? '演示数据' : '实时数据'}
              </span>
              <span className="text-ink-4" aria-hidden>·</span>
              <button
                type="button"
                onClick={resetZoom}
                data-testid="screen-zoom-indicator"
                title="鼠标滚轮可缩放当前大屏内容；点击复位到 100%"
                aria-label={`大屏缩放 ${Math.round(zoom * 100)}%，点击复位`}
                className="inline-flex h-6 items-center gap-1 rounded-sm border border-line-1 px-1.5 font-mono text-[11px] tracking-[0.08em] text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
              >
                缩放 <span className="tj-nums text-ink-2">{Math.round(zoom * 100)}%</span>
              </button>
              <span className="text-ink-4" aria-hidden>·</span>
              <span className="text-ink-3" title={`溯澜 NDR 版本 v${APP_VERSION}`}>
                v{APP_VERSION}
              </span>
            </div>
          </footer>
        </div>
    </div>
  );
}
