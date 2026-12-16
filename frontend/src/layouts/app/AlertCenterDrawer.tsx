import { useNavigate } from 'react-router-dom';
import { BellRing, ChevronRight, RefreshCw } from 'lucide-react';
import { Drawer } from '@/components/ui/Drawer';
import { Button } from '@/components/ui/Button';
import { Banner } from '@/components/ui/Banner';
import { EmptyState } from '@/components/ui/EmptyState';
import { Skeleton } from '@/components/ui/Skeleton';
import { SeverityBadge } from '@/components/domain/SeverityBadge';
import { StatusPill } from '@/components/domain/StatusPill';
import { errorMessage } from '@/api/client';
import { formatRelativeTime } from '@/lib/format';
import { useAlertCenterData } from '@/hooks/useAlertsCenter';
import { useUiStore } from '@/stores/ui';

/**
 * 告警中心抽屉：展示最近 20 条告警（GET /alerts?sort=-last_seen），点击进入告警详情。
 * 复用 useAlertCenterData，WS alert.* 事件到达时自动刷新。
 */
export function AlertCenterDrawer() {
  const open = useUiStore((s) => s.alertCenterOpen);
  const setOpen = useUiStore((s) => s.setAlertCenterOpen);
  const navigate = useNavigate();
  const query = useAlertCenterData(open);
  const items = query.data?.items ?? [];
  const total = query.data?.total ?? 0;
  const newCount = items.filter((a) => a.status === 'new').length;

  const go = (to: string) => {
    setOpen(false);
    navigate(to);
  };

  return (
    <Drawer
      open={open}
      onOpenChange={setOpen}
      title="告警中心"
      description={query.data ? `最近 ${items.length} 条 · 新告警 ${newCount} 条 · 共 ${total} 条` : '最近告警（按最近发生时间倒序）'}
      size="md"
      headerExtra={
        <Button
          variant="ghost"
          size="sm"
          icon={<RefreshCw size={13} className={query.isFetching ? 'animate-spin' : undefined} />}
          onClick={() => void query.refetch()}
          disabled={query.isFetching}
        >
          刷新
        </Button>
      }
      footer={
        <div className="flex items-center justify-between gap-3">
          <span className="hidden text-caption text-ink-4 sm:inline">实时推送由 WS alert.* 事件驱动</span>
          <Button variant="primary" size="sm" iconRight={<ChevronRight size={14} />} onClick={() => go('/alerts')}>
            进入告警中心
          </Button>
        </div>
      }
    >
      {query.isLoading ? (
        <div className="space-y-2">
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-[68px]" />
          ))}
        </div>
      ) : query.isError ? (
        <Banner tone="danger" inline action={<Button variant="secondary" size="sm" onClick={() => void query.refetch()}>重试</Button>}>
          告警列表加载失败：{errorMessage(query.error)}
        </Banner>
      ) : items.length === 0 ? (
        <EmptyState icon={<BellRing size={22} />} title="暂无告警" description="当前没有需要关注的告警；新的告警会通过实时通道推送。" />
      ) : (
        <ul className="space-y-1.5" aria-label="最近告警">
          {items.map((alert) => (
            <li key={alert.id}>
              <button
                type="button"
                onClick={() => go(`/alerts/${alert.id}`)}
                className="group block w-full rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-1)_60%,transparent)] px-3 py-2.5 text-left transition-colors hover:border-line-2 hover:bg-bg-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[color-mix(in_srgb,var(--tj-cyan-500)_45%,transparent)]"
              >
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={alert.severity} size="sm" />
                  <span className="tj-truncate min-w-0 flex-1 text-body font-medium text-ink-1 group-hover:text-cyan-400">{alert.title}</span>
                  <StatusPill status={alert.status} size="sm" />
                </div>
                <div className="mt-1.5 flex items-center gap-2 text-caption text-ink-3">
                  <span className="tj-truncate min-w-0 flex-1 font-mono text-[11px]">
                    {alert.src_ip || alert.dst_ip ? `${alert.src_ip ?? '—'} → ${alert.dst_ip ?? '—'}` : alert.alert_uid}
                  </span>
                  <span className="shrink-0 text-ink-4" title={alert.last_seen ?? alert.created_at}>
                    {formatRelativeTime(alert.last_seen ?? alert.created_at)}
                  </span>
                </div>
              </button>
            </li>
          ))}
        </ul>
      )}
    </Drawer>
  );
}
