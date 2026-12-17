import { useEffect } from 'react';
import { Outlet, useLocation } from 'react-router-dom';
import { FlaskConical, WifiOff } from 'lucide-react';
import { PageErrorBoundary } from '@/components/PageErrorBoundary';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { DEMO_BANNER_TEXT, useSystemInfo } from '@/hooks/useSystemInfo';
import { findRoute } from '@/app/routes';
import { useUiStore } from '@/stores/ui';
import { useWsStatus } from '@/realtime/hooks';
import { AppSidebar } from './app/AppSidebar';
import { AppTopbar } from './app/AppTopbar';
import { CommandPalette } from './app/CommandPalette';
import { AlertCenterDrawer } from './app/AlertCenterDrawer';
import { UpdateNoticeBanner } from '@/components/UpdateNotice';

/**
 * 控制台主布局：
 * - 侧栏（232/64，<1024 为抽屉）+ 顶栏 56px + 内容区（padding 24，不限宽）；
 * - 演示模式金色细条 / WS 断开橙色细条；
 * - 全局命令面板（⌘K / Ctrl+K）、告警中心抽屉；
 * - 路由切换时按 pathname 重置页面错误边界并做 200ms 淡入。
 */
export default function AppLayout() {
  const location = useLocation();
  const { pathname, search } = location;
  const route = findRoute(pathname);
  useDocumentTitle(route?.title ?? '溯澜 NDR');

  const { demoMode } = useSystemInfo();
  const wsStatus = useWsStatus();
  const mobileNavOpen = useUiStore((s) => s.mobileNavOpen);
  const setMobileNavOpen = useUiStore((s) => s.setMobileNavOpen);
  const setCommandOpen = useUiStore((s) => s.setCommandOpen);

  // 路由切换时关闭移动端抽屉
  useEffect(() => {
    setMobileNavOpen(false);
  }, [pathname, search, setMobileNavOpen]);

  // 移动端抽屉：Esc 关闭
  useEffect(() => {
    if (!mobileNavOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setMobileNavOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [mobileNavOpen, setMobileNavOpen]);

  // 全局搜索快捷键 ⌘K / Ctrl+K
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCommandOpen(!useUiStore.getState().commandOpen);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [setCommandOpen]);

  const wsDown = wsStatus === 'reconnecting' || wsStatus === 'disconnected';

  return (
    <div className="flex h-dvh overflow-hidden bg-bg-0 text-ink-2">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:left-3 focus:top-3 focus:z-toast focus:rounded-md focus:bg-bg-2 focus:px-3 focus:py-2 focus:text-ink-1"
      >
        跳到主要内容
      </a>

      <AppSidebar />

      {/* 移动端导航抽屉（<1024） */}
      {mobileNavOpen && (
        <div className="fixed inset-0 z-drawer lg:hidden" role="dialog" aria-modal="true" aria-label="导航菜单">
          <div
            className="absolute inset-0 animate-tj-fade-in bg-scrim backdrop-blur-[2px]"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden
          />
          <div className="absolute inset-y-0 left-0 animate-tj-fade-in shadow-overlay">
            <AppSidebar mobile />
          </div>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <AppTopbar onOpenMobileNav={() => setMobileNavOpen(true)} />

        {demoMode && (
          <div
            role="status"
            className="flex h-6 shrink-0 items-center justify-center gap-1.5 border-b border-[color-mix(in_srgb,var(--tj-gold-500)_22%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_9%,transparent)] text-caption tracking-[0.04em] text-gold-500"
          >
            <FlaskConical size={12} aria-hidden /> {DEMO_BANNER_TEXT}
          </div>
        )}
        <UpdateNoticeBanner />
        {wsDown && (
          <div
            role="status"
            aria-live="polite"
            className="flex h-6 shrink-0 items-center justify-center gap-1.5 border-b border-[color-mix(in_srgb,var(--tj-warn)_22%,transparent)] bg-[color-mix(in_srgb,var(--tj-warn)_9%,transparent)] text-caption tracking-[0.04em] text-warn"
          >
            <WifiOff size={12} aria-hidden /> 实时连接已断开，正在重连…
          </div>
        )}

        <main
          id="main-content"
          tabIndex={-1}
          className="tj-scroll relative min-h-0 flex-1 overflow-y-auto overflow-x-hidden px-4 py-5 focus:outline-none lg:px-6 lg:py-6"
        >
          <div className="mx-auto w-full max-w-[1720px]">
            <PageErrorBoundary resetKey={pathname}>
              <div key={pathname} className="animate-tj-fade-in">
                <Outlet />
              </div>
            </PageErrorBoundary>
          </div>
        </main>
      </div>

      <CommandPalette />
      <AlertCenterDrawer />
    </div>
  );
}
