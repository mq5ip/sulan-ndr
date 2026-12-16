// 响应处置页：动作 / 策略 / 防火墙设备 / 厂商支持矩阵
import { useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Clock, FlaskConical, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Badge, Banner, Button, Tabs, TabsContent, TabsList, TabsTrigger, Tag } from '@/components/ui';
import { PageHeader, StatCard } from '@/components/domain';
import { useTabParam } from '@/hooks/useUrlParam';
import { responseApi } from '@/api/ops/response';
import { ActionsTab } from './ActionsTab';
import { PoliciesTab } from './PoliciesTab';
import { FirewallsTab } from './FirewallsTab';
import { VendorsTab } from './VendorsTab';

const TABS = ['actions', 'policies', 'firewalls', 'vendors'] as const;
type ResponseTab = (typeof TABS)[number];

export default function ResponsePage() {
  const qc = useQueryClient();
  const [rawTab, setTab] = useTabParam('actions');
  const tab: ResponseTab = (TABS as readonly string[]).includes(rawTab) ? (rawTab as ResponseTab) : 'actions';
  const [presetVendor, setPresetVendor] = useState<string | null>(null);

  const statsQ = useQuery({ queryKey: ['ops', 'response', 'stats'], queryFn: () => responseApi.stats(), refetchInterval: 30_000 });
  const policiesQ = useQuery({ queryKey: ['ops', 'response', 'policies', 'enabled-count'], queryFn: () => responseApi.policies({ enabled: 'true', page: 1, page_size: 1 }), refetchInterval: 30_000 });
  const enabledPolicyCount = policiesQ.data?.total ?? null;
  const stats = (statsQ.data ?? {}) as Record<string, any>;
  const byStatus = (stats.by_status ?? {}) as Record<string, number>;
  const total = typeof stats.total === 'number' ? stats.total : byStatus ? Object.values(byStatus).reduce((a, b) => a + (Number(b) || 0), 0) : 0;
  const successCount = Number(stats.success ?? byStatus.success ?? 0);
  const failedCount = Number(stats.failed ?? byStatus.failed ?? 0);
  const pendingApproval = Number(stats.pending_approval ?? byStatus.pending_approval ?? 0);
  const simulated = Number(stats.simulated ?? 0);
  const live = Number(stats.live ?? 0);
  const successRate = total > 0 ? `${Math.round((successCount / total) * 100)}%` : '—';

  const refreshAll = () => { void qc.invalidateQueries({ queryKey: ['ops', 'response'] }); };
  const pickVendor = (vendor: string) => { setPresetVendor(vendor); setTab('firewalls'); };

  return (
    <div className="space-y-4" data-testid="response-page">
      <PageHeader
        title="响应处置"
        icon={<ShieldAlert size={18} />}
        description="告警条件 → 响应策略 → 防火墙联动动作的审批与执行闭环。默认模拟 / 演练模式，真实设备联动受双门控、审批与审计约束。"
        meta={<span className="flex flex-wrap items-center gap-1.5"><span className="font-mono text-[11px] text-ink-4">GET /api/v1/response</span><Tag tone="purple">默认模拟</Tag><Badge tone="gold">审批留痕</Badge><Badge tone="cyan">国产防火墙</Badge></span>}
        actions={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={statsQ.isFetching} onClick={refreshAll}>刷新</Button>}
      />

      {statsQ.error ? <Banner tone="warn">响应统计暂不可用：{(statsQ.error as { message?: string })?.message ?? '接口请求失败'}。下方动作 / 策略 / 设备列表仍可正常使用。</Banner> : null}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" data-testid="response-stats">
        <StatCard label="响应动作总数" value={statsQ.isLoading ? '—' : total} unit="条" icon={<Activity size={16} />} tone="cyan" loading={statsQ.isLoading} hint={`成功 ${successCount} · 失败 ${failedCount} · 成功率 ${successRate}`} onClick={() => setTab('actions')} />
        <StatCard label="待审批动作" value={statsQ.isLoading ? '—' : pendingApproval} unit="条" icon={<Clock size={16} />} tone={pendingApproval > 0 ? 'gold' : 'ok'} loading={statsQ.isLoading} hint={pendingApproval > 0 ? '点击查看待审批动作' : '当前没有等待审批的动作'} onClick={() => setTab('actions')} />
        <StatCard label="模拟执行" value={statsQ.isLoading ? '—' : simulated} unit="条" icon={<FlaskConical size={16} />} tone="simulated" loading={statsQ.isLoading} hint={`实时执行 ${live} 条 · 不触碰真实防火墙`} onClick={() => setTab('actions')} />
        <StatCard label="已启用策略" value={policiesQ.isLoading ? '—' : (enabledPolicyCount ?? '—')} unit="条" icon={<ShieldCheck size={16} />} tone="ok" loading={policiesQ.isLoading} hint={policiesQ.error ? '策略统计暂不可用，点击查看策略列表' : '命中条件时按策略模式进入审批 / 自动执行 / 演练'} onClick={() => setTab('policies')} />
      </div>

      <Tabs value={tab} onValueChange={(v) => setTab(v)}>
        <TabsList aria-label="响应处置分区">
          <TabsTrigger value="actions">响应动作</TabsTrigger>
          <TabsTrigger value="policies">响应策略</TabsTrigger>
          <TabsTrigger value="firewalls">防火墙设备</TabsTrigger>
          <TabsTrigger value="vendors">厂商支持矩阵</TabsTrigger>
        </TabsList>
        <TabsContent value="actions" className="mt-4">{tab === 'actions' ? <ActionsTab /> : null}</TabsContent>
        <TabsContent value="policies" className="mt-4">{tab === 'policies' ? <PoliciesTab /> : null}</TabsContent>
        <TabsContent value="firewalls" className="mt-4">{tab === 'firewalls' ? <FirewallsTab presetVendor={presetVendor} onPresetConsumed={() => setPresetVendor(null)} /> : null}</TabsContent>
        <TabsContent value="vendors" className="mt-4">{tab === 'vendors' ? <VendorsTab onPickVendor={pickVendor} /> : null}</TabsContent>
      </Tabs>
    </div>
  );
}
