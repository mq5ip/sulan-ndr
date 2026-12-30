// 系统服务：服务状态查看、模拟/真实重启（428 确认令牌流程）
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, RefreshCw, RotateCw, ServerCog } from 'lucide-react';
import { Banner, Button, ConfirmDialog, Tag } from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { useConfirmedAction } from '@/hooks/useConfirmedAction';
import { systemOpsApi } from '@/api/ops/system';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatUptime } from '@/lib/format';
import { toast } from '@/stores/toast';

interface ServiceItem {
  name: string;
  display_name?: string;
  description?: string;
  status?: string;
  managed?: boolean;
  pid?: number | null;
  uptime_seconds?: number | null;
  restartable?: boolean;
  requires_confirm?: boolean;
  on_linux?: boolean;
  simulated?: boolean;
  last_checked_at?: string | null;
  detail?: string;
}

interface ServicesResponse {
  items: ServiceItem[];
  platform?: { is_linux?: boolean; is_docker?: boolean; systemd_available?: boolean };
}

const STATUS_META: Record<string, { label: string; tone: 'ok' | 'gold' | 'neutral' | 'cinnabar' }> = {
  running: { label: '运行中', tone: 'ok' },
  stopped: { label: '已停止', tone: 'neutral' },
  degraded: { label: '异常', tone: 'gold' },
  unknown: { label: '未知', tone: 'neutral' },
};

export default function ServicesTab() {
  const { isAdmin } = useOpsRole();
  const qc = useQueryClient();
  const [target, setTarget] = useState('');
  const [result, setResult] = useState<Record<string, unknown> | null>(null);

  const q = useQuery({
    queryKey: ['ops', 'system', 'services'],
    queryFn: () => systemOpsApi.services() as unknown as Promise<ServicesResponse>,
    refetchInterval: 15_000,
  });
  const items: ServiceItem[] = Array.isArray(q.data?.items) ? q.data.items : [];
  const platform = q.data?.platform ?? {};
  const simulatedPlatform = !platform.is_linux;

  const restart = useConfirmedAction<[string], Record<string, unknown>>({
    action: 'service.restart',
    target,
    purpose: 'ui:service.restart',
    // Resolve from the invoked service name so setTarget()'s async render
    // cannot mismatch the confirmation token's target.
    resolveTarget: (args) => args[0] || target,
    execute: (args, token) => systemOpsApi.restartService(args[0], token),
    onSuccess: (res) => {
      setResult(res);
      void qc.invalidateQueries({ queryKey: ['ops', 'system', 'services'] });
    },
    onError: (e) => toast.error(errorMessage(e, '重启服务失败')),
  });

  const handleRestart = (svc: ServiceItem) => {
    setResult(null);
    setTarget(svc.name);
    void restart.run(svc.name);
  };

  const runningCount = items.filter((s) => s.status === 'running').length;
  const abnormalCount = items.filter((s) => s.status === 'degraded' || s.status === 'stopped').length;
  const targetSvc = items.find((s) => s.name === target);

  return (
    <div className="flex flex-col gap-4" data-testid="system-services-tab">
      <div className="flex items-center justify-between gap-3">
        <div className="text-small text-ink-3">
          {q.dataUpdatedAt ? `最近刷新：${formatDateTime(new Date(q.dataUpdatedAt).toISOString())}` : '服务状态每 15 秒自动刷新'}
        </div>
        <Button variant="secondary" size="sm" icon={<RefreshCw size={14} className={q.isFetching ? 'animate-spin' : ''} />} onClick={() => void q.refetch()} disabled={q.isFetching}>
          刷新
        </Button>
      </div>

      {simulatedPlatform ? (
        <Banner tone="sim">
          当前为非 Linux 平台：服务状态为模拟数据，重启操作仅返回模拟结果，不会执行真实的服务管理命令。
        </Banner>
      ) : (
        <Banner tone="info">
          重启 Linux 托管的服务需要管理员权限与二次确认令牌；不可由平台管理的服务会返回冲突提示。
        </Banner>
      )}

      {!isAdmin ? <Banner tone="readonly">只读账号可查看服务状态，重启操作需要管理员权限。</Banner> : null}

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="服务总数" value={items.length} icon={<ServerCog size={18} />} tone="cyan" loading={q.isLoading} />
        <StatCard label="运行中" value={runningCount} icon={<Activity size={18} />} tone="ok" loading={q.isLoading} />
        <StatCard label="停止 / 异常" value={abnormalCount} tone={abnormalCount > 0 ? 'cinnabar' : 'neutral'} loading={q.isLoading} />
        <StatCard
          label="运行平台"
          value={platform.is_docker ? 'Docker' : platform.systemd_available ? 'systemd' : simulatedPlatform ? '模拟模式' : '主机'}
          tone="neutral"
          hint={`Linux：${platform.is_linux ? '是' : '否'}`}
          loading={q.isLoading}
        />
      </div>

      {result ? (
        <Banner
          tone={result.simulated ? 'warn' : 'info'}
          onClose={() => setResult(null)}
        >
          <strong>{String(result.name ?? target)}：</strong>{String(result.message ?? '操作已完成')}
          {result.status ? <span>（状态：{String(result.status)}）</span> : null}
        </Banner>
      ) : null}

      {q.isError ? (
        <OpsErrorBanner error={q.error} title="加载服务状态失败" onRetry={() => void q.refetch()} />
      ) : (
        <SectionCard title="平台服务" description="平台组件运行状态与重启入口" padding="md" loading={q.isLoading}>
          {items.length === 0 ? (
            <div className="py-8 text-center text-small text-ink-3">暂无服务信息</div>
          ) : (
            <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
              {items.map((svc) => {
                const meta = STATUS_META[svc.status ?? 'unknown'] ?? STATUS_META.unknown;
                const canRestart = Boolean(svc.restartable) || Boolean(svc.simulated);
                return (
                  <div
                    key={svc.name}
                    data-testid={`service-card-${svc.name}`}
                    className="flex flex-col gap-2 rounded-lg border border-line-2 bg-bg-2 p-3.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-body font-medium text-ink-1">{svc.display_name || svc.name}</span>
                          <Tag tone={meta.tone}>{meta.label}</Tag>
                          {svc.simulated ? <Tag tone="gold">模拟</Tag> : null}
                          {svc.managed ? <Tag tone="cyan">平台托管</Tag> : <Tag tone="neutral">外部</Tag>}
                        </div>
                        <div className="mt-0.5 font-mono text-small text-ink-4">{svc.name}</div>
                      </div>
                      <RoleButton
                        minRole="admin"
                        variant="secondary"
                        size="sm"
                        icon={<RotateCw size={13} />}
                        loading={restart.running && target === svc.name}
                        disabled={!canRestart}
                        deniedTip="重启服务需要管理员权限"
                        disabledTip={!canRestart ? '该服务不可通过平台重启' : undefined}
                        onClick={() => handleRestart(svc)}
                      >
                        重启
                      </RoleButton>
                    </div>
                    {svc.description ? <div className="text-small text-ink-2">{svc.description}</div> : null}
                    {svc.detail ? <div className="text-small text-ink-3">{svc.detail}</div> : null}
                    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-small text-ink-3">
                      {svc.pid !== null && svc.pid !== undefined ? <span>PID：{svc.pid}</span> : null}
                      {svc.uptime_seconds !== null && svc.uptime_seconds !== undefined ? <span>运行时长：{formatUptime(svc.uptime_seconds)}</span> : null}
                      {svc.last_checked_at ? <span>检查时间：{formatDateTime(svc.last_checked_at)}</span> : null}
                      {svc.requires_confirm ? <span>重启需二次确认</span> : null}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </SectionCard>
      )}

      <ConfirmDialog
        open={restart.open}
        onOpenChange={(o) => {
          if (!o) restart.cancel();
        }}
        title="确认重启服务？"
        target={targetSvc?.display_name ? `${targetSvc.display_name}（${restart.pendingTarget || target}）` : (restart.pendingTarget || target)}
        impact={simulatedPlatform
          ? '当前为模拟环境：确认后仅返回模拟重启结果，不会执行真实重启。'
          : '重启期间该服务会短暂中断；需要管理员权限与确认令牌。'}
        confirmLabel="确认重启"
        tone="danger"
        loading={restart.confirming || restart.running}
        error={restart.error}
        onConfirm={() => void restart.confirm()}
      >
        {restart.expired ? (
          <div className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-3 px-3 py-2 text-small text-ink-2">
            <span>确认令牌已过期，需要重新获取。</span>
            <Button variant="secondary" size="sm" loading={restart.issuing} onClick={() => void restart.reissue()}>
              重新获取令牌
            </Button>
          </div>
        ) : restart.token ? (
          <div className="text-small text-ink-3">确认令牌有效期剩余 {restart.remainingSeconds} 秒。</div>
        ) : null}
      </ConfirmDialog>
    </div>
  );
}
