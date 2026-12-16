// T62：总览页实时窗口的新鲜度提示（每秒跳动；>10s 或刷新失败标为陈旧/更新失败，不把旧快照说成实时）。
import { describeFreshness, REALTIME_STALE_AFTER_MS } from '@/pages/screen/realtime';
import { useNowTick } from '@/pages/screen/hooks';
import { cn } from '@/lib/cn';

export interface DashboardOverviewFreshnessProps {
  updatedAt: number | null;
  isError?: boolean;
  now?: number;
}

export function DashboardOverviewFreshness({ updatedAt, isError = false, now }: DashboardOverviewFreshnessProps) {
  const tick = useNowTick(1000);
  if (!updatedAt) return null;
  const current = now ?? tick;
  const freshness = describeFreshness(updatedAt, current, { staleAfterMs: REALTIME_STALE_AFTER_MS, failed: isError });
  return (
    <span
      data-testid="dashboard-overview-freshness"
      data-stale={freshness.stale ? 'true' : 'false'}
      className={cn('tj-nums tabular-nums', freshness.stale ? 'font-medium text-gold-500' : 'text-ink-4')}
      title={freshness.stale ? '数据陈旧：显示的是上次成功快照' : '总览实时快照新鲜度'}
    >
      {freshness.label}
    </span>
  );
}
