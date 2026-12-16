// T62：控制台总览常驻实时状态区（GET /dashboards/realtime-status，每 3s 轮询；失败退避保留旧快照）。
import { Activity, RefreshCw } from 'lucide-react';
import { Button } from '@/components/ui/Button';
import { SectionCard } from '@/components/domain/SectionCard';
import { useRealtimeStatusQuery } from '@/pages/screen/components/RealtimeStatusBar';
import { RealtimeStatusPanel } from '@/pages/screen/components/RealtimeStatusPanel';
import { usePrefersReducedMotion } from '@/pages/screen/hooks';
import { cn } from '@/lib/cn';

export function DashboardRealtimeStatus() {
  const { data, updatedAt, now, isError, isLoading, isFetching, refetch } = useRealtimeStatusQuery();
  const reduce = usePrefersReducedMotion();

  return (
    <div data-testid="dashboard-realtime-status">
      <SectionCard
        title={
          <span className="inline-flex items-center gap-1.5">
            <Activity size={15} className="text-cyan-400" aria-hidden />
            实时状态
          </span>
        }
        description="最近 60 秒实时窗口 · 每 3 秒轮询 GET /api/v1/dashboards/realtime-status · 页面隐藏暂停，失败指数退避并保留上次快照"
        actions={
          <Button
            variant="secondary"
            size="sm"
            onClick={refetch}
            data-testid="dashboard-realtime-refresh"
            icon={<RefreshCw size={12} className={cn(isFetching && !reduce && 'animate-spin')} aria-hidden />}
          >
            刷新状态
          </Button>
        }
      >
        <RealtimeStatusPanel
          data={data}
          updatedAt={updatedAt}
          now={now}
          isError={isError}
          isLoading={isLoading}
          reducedMotion={reduce}
        />
      </SectionCard>
    </div>
  );
}
