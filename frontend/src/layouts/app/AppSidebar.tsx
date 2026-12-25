import { Link, NavLink, useLocation } from 'react-router-dom';
import { Lock, PanelLeftClose, PanelLeftOpen, X } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { CompassMark } from '@/components/BrandMark';
import { Tooltip } from '@/components/ui/Tooltip';
import { hasRole } from '@/lib/permissions';
import { APP_NAME_EN } from '@/lib/version';
import { RuntimeVersionLabel, useRuntimeVersion } from '@/components/RuntimeVersion';
import { cn } from '@/lib/cn';
import { navRoutesByGroup, preloadRoutePage, resolveActiveNav, type RouteDef } from '@/app/routes';
import { selectRole, useAuthStore } from '@/stores/auth';
import { useUiStore } from '@/stores/ui';

export interface AppSidebarProps {
  /** 移动端抽屉形态：强制展开、带关闭按钮、不渲染折叠按钮 */
  mobile?: boolean;
}

interface SidebarLinkProps {
  route: RouteDef;
  icon: LucideIcon;
  collapsed: boolean;
  active: boolean;
  locked: boolean;
  onNavigate?: () => void;
}

function SidebarLinkInner({ route, icon: Icon, collapsed, active, locked, onNavigate }: SidebarLinkProps) {
  const label = route.navLabel ?? route.title;
  return (
    <NavLink
      to={route.path}
      onClick={onNavigate}
      onMouseEnter={() => preloadRoutePage(route.path)}
      onFocus={() => preloadRoutePage(route.path)}
      aria-current={active ? 'page' : undefined}
      aria-label={collapsed ? label : undefined}
      title={collapsed ? undefined : locked ? `${label} · 需要更高权限` : undefined}
      className={cn(
        'group relative flex h-9 items-center rounded-md text-body transition-colors duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)]',
        collapsed ? 'justify-center px-0' : 'gap-2.5 px-2.5',
        active
          ? 'bg-[color-mix(in_srgb,var(--tj-cyan-500)_13%,transparent)] text-ink-1'
          : 'text-ink-2 hover:bg-bg-3 hover:text-ink-1',
        locked && !active && 'text-ink-4 hover:text-ink-3',
      )}
    >
      {active && (
        <span
          className="absolute left-0 top-1/2 h-4 w-[2px] -translate-y-1/2 rounded-full bg-cyan-400 shadow-[0_0_8px_var(--tj-cyan-500)]"
          aria-hidden
        />
      )}
      <Icon
        size={16}
        strokeWidth={1.75}
        className={cn('shrink-0', active ? 'text-cyan-400' : locked ? 'text-ink-4' : 'text-ink-3 group-hover:text-ink-2')}
        aria-hidden
      />
      {!collapsed && <span className="tj-truncate flex-1">{label}</span>}
      {!collapsed && locked && <Lock size={12} className="shrink-0 text-ink-4" aria-hidden />}
      {collapsed && locked && <Lock size={9} className="absolute right-1.5 top-1.5 text-ink-4" aria-hidden />}
    </NavLink>
  );
}

function SidebarLink(props: SidebarLinkProps) {
  const { route, collapsed, locked } = props;
  const label = route.navLabel ?? route.title;
  const inner = <SidebarLinkInner {...props} />;
  if (!collapsed) return inner;
  return (
    <Tooltip content={locked ? `${label} · 需要管理员权限` : label} side="right">
      {inner}
    </Tooltip>
  );
}

/**
 * 侧栏：固定 232px / 折叠 64px（localStorage 持久化）。
 * 移动端（<1024）以抽屉形态由 AppLayout 渲染。导航项顺序 = 路由表顺序。
 * 角色不足的导航项保留但置灰 + 锁图标，点击后由 RequireRole 原地展示 403。
 */
export function AppSidebar({ mobile = false }: AppSidebarProps) {
  const storedCollapsed = useUiStore((s) => s.sidebarCollapsed);
  const collapsed = storedCollapsed && !mobile;
  const toggleSidebar = useUiStore((s) => s.toggleSidebar);
  const setMobileNavOpen = useUiStore((s) => s.setMobileNavOpen);
  const role = useAuthStore(selectRole);
  const { pathname } = useLocation();
  const active = resolveActiveNav(pathname);
  const groups = navRoutesByGroup();
  const runtimeVersion = useRuntimeVersion();

  return (
    <aside
      className={cn(
        'h-full shrink-0 flex-col border-r border-line-1 bg-[linear-gradient(180deg,var(--tj-bg-1)_0%,var(--tj-bg-0)_100%)]',
        mobile ? 'flex w-[256px]' : 'hidden lg:flex',
        !mobile && (collapsed ? 'w-16' : 'w-[232px]'),
        !mobile && 'transition-[width] duration-200 ease-out',
      )}
      aria-label="主导航"
      data-collapsed={collapsed ? 'true' : 'false'}
    >
      {/* 品牌 */}
      <div className={cn('flex h-14 shrink-0 items-center border-b border-line-1', collapsed ? 'justify-center px-2' : 'gap-2.5 px-4')}>
        <Link
          to="/dashboard"
          className="flex min-w-0 items-center gap-2.5 rounded-sm focus-visible:outline-none"
          aria-label="溯澜 NDR · 返回总览"
        >
          <CompassMark size={28} />
          {!collapsed && (
            <span className="min-w-0">
              <span className="block font-display text-[20px] font-semibold leading-none tracking-[0.14em] text-ink-1">溯澜</span>
              <span className="mt-1 block font-mono text-[9px] uppercase tracking-[0.24em] text-ink-4">Sulan · NDR</span>
            </span>
          )}
        </Link>
        {mobile && (
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="ml-auto flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1"
            aria-label="关闭导航"
          >
            <X size={16} aria-hidden />
          </button>
        )}
      </div>

      {/* 导航区 */}
      <nav className="tj-scroll min-h-0 flex-1 overflow-y-auto px-2 py-1.5" aria-label="功能导航">
        {groups.map(({ group, items }) => (
          <div key={group.id} className="mb-0.5">
            {collapsed ? (
              <div className="mx-auto my-2 h-px w-7 bg-line-1" aria-hidden />
            ) : (
              <div className="flex items-baseline justify-between px-2.5 pb-1 pt-3">
                <span className="text-[11px] font-medium tracking-[0.14em] text-ink-3">{group.label}</span>
                <span className="font-mono text-[9px] tracking-[0.2em] text-ink-4">{group.caption}</span>
              </div>
            )}
            <ul className="space-y-0.5">
              {items.map((route) => (
                <li key={route.path}>
                  <SidebarLink
                    route={route}
                    icon={route.icon}
                    collapsed={collapsed}
                    active={active?.path === route.path}
                    locked={!hasRole(role, route.minRole)}
                    onNavigate={mobile ? () => setMobileNavOpen(false) : undefined}
                  />
                </li>
              ))}
            </ul>
          </div>
        ))}
      </nav>

      {/* 底部：版本号 + 折叠开关 */}
      <div className="shrink-0 border-t border-line-1 p-2">
        {!collapsed && (
          <RuntimeVersionLabel
            layout="stacked"
            testId="sidebar-version"
            className="px-2 pb-1.5 pt-0.5 font-mono text-[10px] tracking-[0.06em] text-ink-4"
          />
        )}
        {!mobile && (
          <button
            type="button"
            onClick={toggleSidebar}
            className="flex h-8 w-full items-center justify-center gap-2 rounded-md text-ink-3 transition-colors hover:bg-bg-3 hover:text-ink-1"
            aria-label={collapsed ? `展开侧栏（当前 ${APP_NAME_EN} v${runtimeVersion.version}）` : '折叠侧栏'}
            aria-pressed={collapsed}
            title={collapsed ? `展开侧栏 · v${runtimeVersion.version}` : undefined}
          >
            {collapsed ? (
              <PanelLeftOpen size={16} aria-hidden />
            ) : (
              <>
                <PanelLeftClose size={16} aria-hidden />
                <span className="text-small">收起侧栏</span>
              </>
            )}
          </button>
        )}
      </div>
    </aside>
  );
}