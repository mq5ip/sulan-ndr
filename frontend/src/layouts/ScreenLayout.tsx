import { useEffect, useRef, useState } from 'react';
import { Link, Outlet, useLocation } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Maximize2, Minimize2, Radio, RefreshCw, Volume2, VolumeX } from 'lucide-react';
import { CompassMark } from '@/components/BrandMark';
import { Button } from '@/components/ui/Button';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAlertCenterData } from '@/hooks/useAlertsCenter';
import { useWsStatus } from '@/realtime/hooks';
import { cn } from '@/lib/cn';
import { formatDate, formatTime } from '@/lib/format';
import { APP_VERSION } from '@/lib/version';
import { findRoute, resolveActiveNav, screenNavRoutes } from '@/app/routes';
import { normalizeSeverity, severityLabel } from '@/components/domain/SeverityBadge';
import { useSystemInfo } from '@/hooks/useSystemInfo';
import { useScreenTts } from '@/pages/screen/hooks';
import { ScreenRealtimeStatusBar } from '@/pages/screen/components/RealtimeStatusBar';
import '@/pages/screen/screen.css';

/** 大屏画布逻辑尺寸（16:9） */
export const SCREEN_WIDTH = 1920;
export const SCREEN_HEIGHT = 1080;
/** 软刷新间隔（15s）：失效 ['screen' | 'stats' | 'alerts' | 'incidents' | 'dashboard'] 前缀的查询 */
export const SCREEN_REFRESH_MS = 15_000;
export const SCREEN_REFRESH_PREFIXES = ['screen', 'stats', 'alerts', 'incidents', 'dashboard'];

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
  disconnected: { label: '实时通道已断开', dot: 'bg-cinnabar-500 animate-dot-pulse', text: 'text-cinnabar-500' },
  idle: { label: '实时通道离线', dot: 'bg-ink-4', text: 'text-ink-4' },
};

/**
 * 态势大屏布局：1920×1080 固定画布等比缩放居中（16:9 黑边）。
 * 顶栏 72px（品牌 / 四屏切换 / 时钟 / 示警总数 / 全屏 / 返回控制台）
 * 底栏 40px（数据同步、WS 状态、最新告警滚动）
 * 路由切换 200ms 淡入；每 15s 软刷新；大屏不出现滚动条。
 */
export default function ScreenLayout() {
  const location = useLocation();
  const { pathname } = location;
  const route = findRoute(pathname);
  const activeNav = resolveActiveNav(pathname);
  useDocumentTitle(route?.title ?? '态势大屏');

  const containerRef = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(1);
  const now = useNow(1000);
  const wsStatus = useWsStatus();
  const ws = WS_FOOTER[wsStatus] ?? WS_FOOTER.idle;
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
  useEffect(() => {
    let cancelled = false;
    const tick = async () => {
      if (document.visibilityState === 'hidden') return;
      setSyncing(true);
      try {
        await queryClient.invalidateQueries({
          predicate: (q) => SCREEN_REFRESH_PREFIXES.includes(String(q.queryKey[0] ?? '')),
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

  // 画布等比缩放居中
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth;
      const h = el.clientHeight;
      if (w <= 0 || h <= 0) return;
      setScale(Math.min(w / SCREEN_WIDTH, h / SCREEN_HEIGHT));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    window.addEventListener('resize', update);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', update);
    };
  }, []);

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
    <div className="fixed inset-0 flex items-center justify-center overflow-hidden bg-black" data-testid="screen-layout">
      {/* 缩放画布 */}
      <div
        ref={containerRef}
        className="absolute inset-0 flex items-center justify-center"
        aria-hidden
      />
      <div
        className="relative shrink-0 select-none overflow-hidden bg-bg-0 text-ink-2"
        style={{ width: SCREEN_WIDTH, height: SCREEN_HEIGHT, transform: `scale(${scale})`, transformOrigin: 'center center' }}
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

        <div className="relative z-10 flex h-full flex-col">
          {/* 顶栏 72px */}
          <header className="flex h-[72px] shrink-0 items-center gap-6 border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_72%,transparent)] px-10">
            <Link to="/dashboard" className="flex shrink-0 items-center gap-3.5 rounded-sm focus-visible:outline-none" title="返回控制台" aria-label="溯澜 NDR · 返回控制台">
              <CompassMark size={40} />
              <div className="min-w-0">
                <div className="flex items-baseline gap-3">
                  <span className="font-display text-[30px] font-semibold leading-none tracking-[0.18em] text-ink-1">
                    溯澜
                    <span className="ml-2 font-mono text-[14px] font-medium tracking-[0.34em] text-cyan-400">NDR</span>
                  </span>
                </div>
                <div className="mt-2 font-mono text-[10px] tracking-[0.3em] text-ink-4">SULAN · REAL-TIME SITUATION AWARENESS</div>
              </div>
            </Link>

            <nav className="mx-auto flex h-full items-stretch gap-1" aria-label="大屏切换">
              {screenNavRoutes.map((r, i) => {
                const active = activeNav?.path === r.path;
                return (
                  <Link
                    key={r.path}
                    to={r.path}
                    aria-current={active ? 'page' : undefined}
                    className={cn(
                      'relative flex items-center gap-2.5 px-5 text-screen-h2 tracking-[0.08em] transition-colors focus-visible:outline-none',
                      active ? 'text-ink-1' : 'text-ink-3 hover:text-ink-2',
                    )}
                  >
                    <span className={cn('font-mono text-[12px] tracking-[0.12em]', active ? 'text-cyan-400' : 'text-ink-4')}>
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

            <div className="flex shrink-0 items-center gap-5">
              <div className="text-right" aria-label="当前时间">
                <div className="tj-nums font-mono text-[26px] font-medium leading-none tracking-[0.06em] text-ink-1">{formatTime(now)}</div>
                <div className="mt-1.5 font-mono text-[11px] tracking-[0.12em] text-ink-4">
                  {formatDate(now)} · {weekdayLabel(now)}
                </div>
              </div>
              <div
                className="min-w-[96px] rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar-500)_35%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar-500)_10%,transparent)] px-3.5 py-1.5 text-right"
                title="告警总数（GET /alerts total）"
              >
                <div className="text-[11px] tracking-[0.22em] text-ink-3">示警总数</div>
                <div className="tj-nums font-mono text-[24px] font-semibold leading-tight text-cinnabar-500">
                  {alertTotal === null ? '—' : alertTotal.toLocaleString('zh-CN')}
                </div>
              </div>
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
                  'relative flex h-9 items-center gap-1.5 rounded-md border px-2.5 text-caption transition-colors focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-40',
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
                className="flex h-9 w-9 items-center justify-center rounded-md border border-line-1 text-ink-3 transition-colors hover:border-line-2 hover:text-ink-1 focus-visible:outline-none"
                aria-label={isFullscreen ? '退出全屏' : '进入全屏'}
                title={isFullscreen ? '退出全屏' : '进入全屏'}
              >
                {isFullscreen ? <Minimize2 size={16} aria-hidden /> : <Maximize2 size={16} aria-hidden />}
              </button>
              <Button variant="secondary" size="md" icon={<ArrowLeft size={14} />} onClick={() => { window.location.assign('/dashboard'); }}>
                返回控制台
              </Button>
            </div>
          </header>

          {/* 内容区：路由切换 200ms 淡入 */}
          <div key={pathname} className="relative min-h-0 flex-1 animate-tj-fade-in overflow-hidden px-10 py-6">
            <Outlet />
          </div>

          {/* 底栏 40px */}
          <footer className="flex h-10 shrink-0 items-center gap-4 border-t border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_72%,transparent)] px-10 text-screen-small">
            <div className="flex shrink-0 items-center gap-2 text-ink-3">
              <RefreshCw size={13} className={cn('text-cyan-400', syncing && 'animate-spin')} aria-hidden />
              <span>
                数据同步 <span className="font-mono text-ink-2">15s</span>
              </span>
              <span className="text-ink-4" aria-hidden>·</span>
              <span>
                上次更新 <span className="tj-nums font-mono text-ink-2">{lastSyncAt ? formatTime(lastSyncAt) : '—'}</span>
              </span>
            </div>
            <div className="flex shrink-0 items-center gap-2" role="status" aria-label={`实时连接：${ws.label}`}>
              <span className={cn('h-2 w-2 rounded-full', ws.dot)} aria-hidden />
              <span className={ws.text}>{ws.label}</span>
            </div>
            <ScreenRealtimeStatusBar />
            <div className="flex min-w-0 flex-1 items-center gap-3 overflow-hidden">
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
            <div className="flex shrink-0 items-center gap-3 font-mono text-[11px] tracking-[0.12em]">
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
              <span className="text-ink-3" title={`溯澜 NDR 版本 v${APP_VERSION}`}>
                v{APP_VERSION}
              </span>
            </div>
          </footer>
        </div>
      </div>
    </div>
  );
}
