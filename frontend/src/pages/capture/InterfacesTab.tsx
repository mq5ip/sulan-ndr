// 采集接口：列举主机网卡与旁路采集候选状态
import { useQuery } from '@tanstack/react-query';
import { ArrowRight, Network, RefreshCw } from 'lucide-react';
import { Banner, Button, EmptyState, Spinner, Tag } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner } from '@/components/ops/common';
import { captureApi } from '@/api/ops/capture';
import { formatDateTime } from '@/lib/format';

export function InterfacesTab({ onGoTasks, onGoPcaps }: { onGoTasks: () => void; onGoPcaps: () => void }) {
  const interfacesQ = useQuery({ queryKey: ['ops', 'capture', 'interfaces'], queryFn: () => captureApi.interfaces(), refetchInterval: 30_000 });
  const items = interfacesQ.data?.items ?? [];
  const candidates = items.filter((i) => i.is_capture_candidate);
  const active = items.filter((i) => i.is_up);
  return (
    <div className="space-y-4" data-testid="capture-interfaces-tab">
      {interfacesQ.error ? <OpsErrorBanner error={interfacesQ.error} onRetry={() => void interfacesQ.refetch()} title="采集接口加载失败" /> : null}
      <Banner tone="info">
        采集接口由后端按当前主机网卡实时枚举、不执行抓包。旁路镜像（SPAN/TAP）场景请确认采集口已接入镜像流量；实时采集在不同平台与权限下可能以降级/模拟方式运行。
      </Banner>
      <SectionCard
        title="主机网卡与采集候选"
        description={items.length > 0 ? `共 ${items.length} 个接口 · ${active.length} 个已启用 · ${candidates.length} 个可采集候选` : '等待接口枚举'}
        padding="none"
        actions={(<div className="flex flex-wrap items-center gap-2"><Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={interfacesQ.isFetching} onClick={() => void interfacesQ.refetch()}>刷新接口</Button><Button size="sm" variant="secondary" icon={<ArrowRight size={13} />} onClick={onGoTasks}>前往采集任务</Button></div>)}
      >
        {interfacesQ.isLoading ? (<div className="flex items-center gap-2 px-4 py-10 text-body text-ink-3"><Spinner size={14} />正在枚举主机网卡…</div>) : null}
        {!interfacesQ.isLoading && items.length === 0 ? (
          <div className="p-4"><EmptyState icon={<Network size={22} />} title="未发现可用网络接口" description="当前主机未返回任何网卡信息；请检查后端运行环境或权限。" action={<Button size="sm" variant="secondary" onClick={onGoTasks}>查看采集任务</Button>} /></div>
        ) : null}
        {items.length > 0 ? (
          <div className="grid gap-3 p-4 lg:grid-cols-2 2xl:grid-cols-3" data-testid="capture-interface-grid">
            {items.map((i) => (
              <div key={i.name} className="min-w-0 rounded-md border border-line-1 bg-bg-2 p-3" data-testid={`capture-interface-${i.name}`}>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate font-mono text-[13px] font-medium text-ink-1" title={i.name}>{i.name}</span>
                  {i.is_up ? <Tag tone="ok">已启用</Tag> : <Tag tone="neutral">未启用</Tag>}
                  {i.is_capture_candidate ? <Tag tone="cyan">采集候选</Tag> : null}
                  {i.selected ? <Tag tone="gold">当前选择</Tag> : null}
                  {i.is_management ? <Tag tone="outline">管理口</Tag> : null}
                  {i.is_loopback ? <Tag tone="outline">回环</Tag> : null}
                  {i.is_virtual ? <Tag tone="purple">虚拟</Tag> : null}
                </div>
                {i.alias ? <div className="mt-0.5 truncate text-[11px] text-ink-3">{i.alias}</div> : null}
                <dl className="mt-2.5 grid grid-cols-2 gap-x-3 gap-y-1.5 text-[12px]">
                  <div className="min-w-0"><dt className="text-[11px] text-ink-3">IPv4 地址</dt><dd className="truncate font-mono text-ink-2">{i.ipv4_address || '—'}</dd></div>
                  <div className="min-w-0"><dt className="text-[11px] text-ink-3">速率</dt><dd className="truncate font-mono text-ink-2">{i.speed_mbps != null ? `${i.speed_mbps} Mbps` : '—'}</dd></div>
                  <div className="min-w-0"><dt className="text-[11px] text-ink-3">MAC 地址</dt><dd className="truncate font-mono text-ink-2">{i.mac || '—'}</dd></div>
                  <div className="min-w-0"><dt className="text-[11px] text-ink-3">采集 / 混杂模式</dt><dd className="truncate text-ink-2">{i.capture_enabled ? '已开启采集' : '未开启采集'} · {i.promiscuous ? '混杂' : '普通'}</dd></div>
                </dl>
                <div className="mt-2 text-[11px] text-ink-3">模式 {i.mode || '—'}</div>
              </div>
            ))}
          </div>
        ) : null}
      </SectionCard>
      <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
        <span>{interfacesQ.dataUpdatedAt ? `最近枚举 ${formatDateTime(new Date(interfacesQ.dataUpdatedAt))}` : ''}</span>
        <Button size="sm" variant="ghost" onClick={onGoPcaps}>进入 PCAP 库</Button>
      </div>
    </div>
  );
}
