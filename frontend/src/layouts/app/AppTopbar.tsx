import { useNavigate } from 'react-router-dom';
import { useLocation } from 'react-router-dom';
import * as DropdownMenu from '@radix-ui/react-dropdown-menu';
import { useQuery } from '@tanstack/react-query';
import {
  Bell,
  ChevronDown,
  ChevronRight,
  Info,
  KeyRound,
  LogOut,
  Megaphone,
  Menu,
  Palette,
  Search,
  Settings,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { IconButton } from '@/components/ui/Button';
import { Tooltip } from '@/components/ui/Tooltip';
import { ROLE_LABEL } from '@/lib/permissions';
import { cn } from '@/lib/cn';
import { formatRelativeTime } from '@/lib/format';
import { groupCaption, groupLabel, resolveActiveNav } from '@/app/routes';
import { useWsStatus } from '@/realtime/hooks';
import type { WsStatus } from '@/realtime/ws';
import { useAuthStore } from '@/stores/auth';
import { useUiStore } from '@/stores/ui';
import { useAlertCenterData } from '@/hooks/useAlertsCenter';
import { broadcastsApi } from '@/api/alerts';
import { severityLabel, normalizeSeverity } from '@/components/domain/SeverityBadge';
import { AppearanceMenu } from '@/layouts/app/AppearanceMenu';

const WS_META: Record<WsStatus, { label: string; dot: string; tip: string }> = {
  idle: { label: '未连接', dot: 'bg-ink-4', tip: '实时通道尚未建立' },
  connecting: { label: '连接中', dot: 'bg-warn animate-dot-pulse', tip: '正在建立实时连接…' },
  connected: { label: '实时', dot: 'bg-ok', tip: '实时通道已连接：告警、事件与播报实时推送' },
  reconnecting: { label: '重连中', dot: 'bg-warn animate-dot-pulse', tip: '实时连接已断开，正在重连…' },
  disconnected: { label: '已断开', dot: 'bg-cinnabar-500 animate-dot-pulse', tip: '实时连接已断开，请检查登录状态或网络' },
};

const WS_NOTICE = '实时连接已断开，正在重连…';

export interface AppTopbarProps {
  onOpenMobileNav: () => void;
}

function MenuItem({ icon: Icon, label, onSelect, danger }: { icon: LucideIcon; label: string; onSelect: () => void; danger?: boolean }) {
  return (
    <DropdownMenu.Item
      onSelect={onSelect}
      className={cn(
        'flex h-8 cursor-pointer select-none items-center gap-2 rounded-sm px-2.5 text-body outline-none transition-colors data-[highlighted]:bg-bg-3',
        danger ? 'text-cinnabar-500 data-[highlighted]:bg-cinnabar-soft' : 'text-ink-2 data-[highlighted]:text-ink-1',
      )}
    >
      <Icon size={14} aria-hidden />
      <span>{label}</span>
    </DropdownMenu.Item>
  );
}

/** 顶栏 56px：面包屑、全局搜索（⌘K/Ctrl-K）、WS 状态灯、语音播报占位开关、播报队列指示、告警中心、用户菜单 */
export function AppTopbar({ onOpenMobileNav }: AppTopbarProps) {
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const activeNav = resolveActiveNav(pathname);
  const wsStatus = useWsStatus();
  const ws = WS_META[wsStatus];

  const user = useAuthStore((s) => s.user);
  const logout = useAuthStore((s) => s.logout);
  const setCommandOpen = useUiStore((s) => s.setCommandOpen);
  const muted = useUiStore((s) => s.broadcastMuted);
  const toggleBroadcastMuted = useUiStore((s) => s.toggleBroadcastMuted);
  const alertCenterOpen = useUiStore((s) => s.alertCenterOpen);
  const setAlertCenterOpen = useUiStore((s) => s.setAlertCenterOpen);

  const alertCenter = useAlertCenterData();
  const newAlertCount = (alertCenter.data?.items ?? []).filter((a) => a.status === 'new').length;

  const queue = useQuery({
    queryKey: ['broadcasts', 'queue'],
    queryFn: () => broadcastsApi.queue(),
    staleTime: 15_000,
    refetchInterval: 30_000,
    retry: 0,
  });
  const pendingBroadcasts = queue.data?.items?.length ?? 0;
  const nextBroadcast = queue.data?.items?.[0];

  const role = user?.role;
  const initial = (user?.username ?? '?').slice(0, 1).toUpperCase();

  const handleLogout = () => {
    void logout().finally(() => navigate('/login', { replace: true }));
  };

  return (
    <header className="relative z-sticky flex h-14 shrink-0 items-center gap-2 border-b border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_88%,transparent)] px-3 backdrop-blur-md lg:gap-3 lg:px-6">
      <button
        type="button"
        onClick={onOpenMobileNav}
        className="-ml-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-bg-3 hover:text-ink-1 lg:hidden"
        aria-label="打开导航"
      >
        <Menu size={18} aria-hidden />
      </button>

      {/* 面包屑 */}
      <div className="flex min-w-0 flex-1 items-center gap-1.5 text-small">
        <span className="hidden font-mono text-[10px] uppercase tracking-[0.18em] text-ink-4 md:inline">
          {activeNav ? groupCaption(activeNav.group) : 'NDR'}
        </span>
        <ChevronRight size={12} className="hidden shrink-0 text-ink-4 md:block" aria-hidden />
        <span className="hidden shrink-0 text-ink-3 md:inline">{activeNav ? groupLabel(activeNav.group) : '溯澜 NDR'}</span>
        <ChevronRight size={12} className="hidden shrink-0 text-ink-4 md:block" aria-hidden />
        <span className="tj-truncate font-medium text-ink-1" aria-current="page">
          {activeNav ? (activeNav.navLabel ?? activeNav.title) : '溯澜 NDR'}
        </span>
      </div>

      {/* 全局搜索入口 */}
      <button
        type="button"
        onClick={() => setCommandOpen(true)}
        className="hidden h-8 w-[240px] items-center gap-2 rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-2)_70%,transparent)] px-3 text-small text-ink-3 transition-colors hover:border-line-2 hover:bg-bg-2 hover:text-ink-2 md:flex xl:w-[320px]"
        aria-label="全局搜索（Ctrl+K 或 ⌘K）"
      >
        <Search size={14} className="shrink-0" aria-hidden />
        <span className="tj-truncate flex-1 text-left">搜索 IP / 域名 / 哈希 / 告警 UID</span>
        <kbd className="shrink-0 rounded-sm border border-line-1 px-1.5 font-mono text-[10px] leading-4 text-ink-4">⌘K</kbd>
      </button>
      <IconButton label="全局搜索" className="md:hidden" onClick={() => setCommandOpen(true)}>
        <Search size={16} aria-hidden />
      </IconButton>

      {/* WS 实时连接状态 */}
      <Tooltip content={ws.tip}>
        <div
          role="status"
          aria-live="polite"
          aria-label={`实时连接：${ws.label}`}
          className="flex h-8 shrink-0 items-center gap-1.5 rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-2)_50%,transparent)] px-2 sm:px-2.5"
        >
          <span className={cn('h-2 w-2 shrink-0 rounded-full', ws.dot)} aria-hidden />
          <span
            className={cn(
              'hidden text-caption sm:inline',
              wsStatus === 'connected' ? 'text-ok' : wsStatus === 'reconnecting' || wsStatus === 'connecting' ? 'text-warn' : wsStatus === 'disconnected' ? 'text-cinnabar-500' : 'text-ink-4',
            )}
          >
            {ws.label}
          </span>
        </div>
      </Tooltip>

      {/* 语音开关（占位：控制浏览器端播报静音偏好，实际播报由业务页 BroadcastPlayer 消费） */}
      <Tooltip content={muted ? '语音播报已静音（点击开启）· 仅影响本浏览器' : '语音播报已开启（点击静音）· 仅影响本浏览器'}>
        <button
          type="button"
          onClick={toggleBroadcastMuted}
          aria-pressed={!muted}
          aria-label={muted ? '开启语音播报' : '静音语音播报'}
          className={cn(
            'flex h-8 shrink-0 items-center gap-1.5 rounded-md px-2 text-small transition-colors',
            muted ? 'text-ink-3 hover:bg-bg-3 hover:text-ink-1' : 'text-cyan-400 hover:bg-cyan-soft',
          )}
        >
          {muted ? <VolumeX size={16} aria-hidden /> : <Volume2 size={16} aria-hidden />}
          <span className="hidden text-caption xl:inline">{muted ? '语音关' : '语音开'}</span>
        </button>
      </Tooltip>

      {/* 待播播报队列 */}
      <Tooltip content={pendingBroadcasts > 0 ? `待播播报 ${pendingBroadcasts} 条${nextBroadcast ? `：${nextBroadcast.text}` : ''}` : '暂无待播播报'}>
        <button
          type="button"
          onClick={() => navigate('/notifications?tab=broadcasts')}
          aria-label={pendingBroadcasts > 0 ? `待播播报 ${pendingBroadcasts} 条` : '播报队列'}
          className={cn(
            'relative flex h-8 shrink-0 items-center gap-1.5 rounded-md px-2 text-small transition-colors hover:bg-bg-3',
            pendingBroadcasts > 0 ? 'text-gold-500' : 'text-ink-3 hover:text-ink-1',
          )}
        >
          <Megaphone size={16} aria-hidden />
          {pendingBroadcasts > 0 && (
            <span className="tj-nums inline-flex h-4 min-w-[18px] items-center justify-center rounded-full bg-[color-mix(in_srgb,var(--tj-gold-500)_22%,transparent)] px-1 font-mono text-[10px] font-semibold leading-none text-gold-500">
              {pendingBroadcasts > 99 ? '99+' : pendingBroadcasts}
            </span>
          )}
        </button>
      </Tooltip>

      {/* 告警中心入口 */}
      <Tooltip content={newAlertCount > 0 ? `告警中心 · ${newAlertCount} 条新告警` : '告警中心'}>
        <button
          type="button"
          onClick={() => setAlertCenterOpen(!alertCenterOpen)}
          aria-label={newAlertCount > 0 ? `告警中心，${newAlertCount} 条新告警` : '告警中心'}
          aria-expanded={alertCenterOpen}
          aria-haspopup="dialog"
          className={cn(
            'relative flex h-8 w-8 shrink-0 items-center justify-center rounded-md transition-colors hover:bg-bg-3',
            alertCenterOpen ? 'bg-bg-3 text-ink-1' : 'text-ink-2 hover:text-ink-1',
          )}
        >
          <Bell size={16} aria-hidden />
          {newAlertCount > 0 && (
            <span className="absolute right-0.5 top-0.5 flex h-2 w-2" aria-hidden>
              <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-cinnabar-500 opacity-60" />
              <span className="relative inline-flex h-2 w-2 rounded-full bg-cinnabar-500" />
            </span>
          )}
        </button>
      </Tooltip>

      {/* 外观风格快捷切换 */}
      <AppearanceMenu />

      <span className="mx-0.5 hidden h-5 w-px shrink-0 bg-line-1 sm:block" aria-hidden />

      {/* 用户菜单 */}
      <DropdownMenu.Root>
        <DropdownMenu.Trigger asChild>
          <button
            type="button"
            className="flex h-8 shrink-0 items-center gap-2 rounded-md pl-1 pr-1.5 text-small text-ink-2 transition-colors hover:bg-bg-3 hover:text-ink-1 data-[state=open]:bg-bg-3 focus-visible:outline-none"
            aria-label="用户菜单"
          >
            <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full border border-[color-mix(in_srgb,var(--tj-gold-500)_45%,transparent)] bg-[color-mix(in_srgb,var(--tj-gold-500)_14%,transparent)] font-display text-[12px] font-semibold leading-none text-gold-500">
              {initial}
            </span>
            <span className="hidden min-w-0 flex-col items-start leading-tight xl:flex">
              <span className="max-w-[120px] truncate text-small text-ink-1">{user?.username ?? '未登录'}</span>
              <span className="text-[9px] tracking-[0.12em] text-ink-4">{role ? ROLE_LABEL[role] : '—'}</span>
            </span>
            <ChevronDown size={14} className="shrink-0 text-ink-4" aria-hidden />
          </button>
        </DropdownMenu.Trigger>
        <DropdownMenu.Portal>
          <DropdownMenu.Content
            align="end"
            sideOffset={6}
            collisionPadding={8}
            className="z-dropdown min-w-[208px] origin-top-right animate-tj-pop-in rounded-md border border-line-2 bg-bg-2 p-1 shadow-overlay"
          >
            <div className="px-2.5 pb-2 pt-1.5">
              <div className="tj-truncate text-body font-medium text-ink-1">{user?.username ?? '—'}</div>
              <div className="mt-0.5 text-caption text-ink-3">
                {role ? `${ROLE_LABEL[role]} · ${role}` : '未知角色'}
                {user?.last_login_at ? ` · 上次登录 ${formatRelativeTime(user.last_login_at)}` : ''}
              </div>
            </div>
            <DropdownMenu.Separator className="my-1 h-px bg-line-1" />
            <MenuItem icon={ShieldCheck} label="账户安全" onSelect={() => navigate('/account/security')} />
            <MenuItem icon={Palette} label="外观与风格" onSelect={() => navigate('/account/appearance')} />
            <MenuItem icon={KeyRound} label="修改密码" onSelect={() => navigate('/change-password')} />
            {role === 'admin' && <MenuItem icon={Settings} label="系统设置" onSelect={() => navigate('/system')} />}
            <MenuItem icon={Info} label="关于溯澜 NDR" onSelect={() => navigate('/about')} />
            <DropdownMenu.Separator className="my-1 h-px bg-line-1" />
            <MenuItem icon={LogOut} label="退出登录" danger onSelect={handleLogout} />
          </DropdownMenu.Content>
        </DropdownMenu.Portal>
      </DropdownMenu.Root>
    </header>
  );
}

export { WS_NOTICE };
