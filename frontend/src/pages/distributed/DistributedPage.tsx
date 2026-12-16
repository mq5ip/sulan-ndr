// 分布式探针：中心概览、节点管理、命令、入库批次与注册令牌
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, BookOpen, Boxes, Database, FileUp, Gauge, Globe2, RadioTower, Server, ShieldCheck, Wifi, WifiOff } from 'lucide-react';
import { Button, Tabs, TabsContent, TabsList, TabsTrigger, Tag } from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { OpsErrorBanner } from '@/components/ops/common';
import { useTabParam } from '@/hooks/useUrlParam';
import { distributedApi } from '@/api/ops/distributed';
import { formatBytes, formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import NodesTab, { DATA_TYPE_LABEL } from './NodesTab';
import CommandsTab from './CommandsTab';
import BatchesTab from './BatchesTab';
import TokensTab from './TokensTab';
import DeployGuideDrawer from './DeployGuideDrawer';
import { useIsReleaseEdition } from '@/lib/edition';

const TABS = ['overview', 'nodes', 'commands', 'batches', 'tokens'] as const;

export default function DistributedPage() {
  const [tab, setTab] = useTabParam('overview');
  const [guideOpen, setGuideOpen] = useState(false);
  const isReleaseEdition = useIsReleaseEdition();
  const active = (TABS as readonly string[]).includes(tab) ? tab : 'overview';
  const statsQ = useQuery({ queryKey: ['ops', 'distributed', 'stats'], queryFn: () => distributedApi.stats(), refetchInterval: 15_000, retry: 1 });
  const s: Record<string, any> = statsQ.data ?? {};
  const nodes: Record<string, any> = s.nodes ?? {};
  const batches: Record<string, any> = s.batches_24h ?? {};
  const records: Record<string, any> = s.records_24h ?? {};
  const recordTotal = Object.values(records).reduce((sum, v) => sum + Number(v ?? 0), 0);

  return (
    <div className="space-y-4" data-testid="distributed-page">
      <PageHeader
        title="分布式探针"
        icon={<RadioTower size={18} />}
        description="多区域旁路探针的接入、配置下发、离线缓存续传与数据入库监控：探针在本地采集并缓存，断网续传、批次幂等去重。"
        actions={
          <div className="flex flex-wrap items-center gap-2 text-caption text-ink-3">
            <span>最近批次：</span>
            <span className="font-mono text-ink-2">{s.last_batch_at ? formatRelativeTime(s.last_batch_at) : '暂无'}</span>
            <Button variant="secondary" size="sm" icon={<BookOpen size={14} />} onClick={() => setGuideOpen(true)} data-testid="distributed-deploy-guide-open">部署指南</Button>
          </div>
        }
      />

      {statsQ.error ? <OpsErrorBanner error={statsQ.error} title="分布统计加载失败" onRetry={() => void statsQ.refetch()} /> : null}

      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="探针节点" value={Number(nodes.total ?? 0)} unit="个" icon={<Server size={16} />} hint={`在线 ${Number(nodes.online ?? 0)} · 离线 ${Number(nodes.offline ?? 0)} · 降级 ${Number(nodes.degraded ?? 0)}`} tone="cyan" loading={statsQ.isLoading} />
        <StatCard label="在线节点" value={Number(nodes.online ?? 0)} unit="个" icon={<Wifi size={16} />} hint={!isReleaseEdition && Number(nodes.demo ?? 0) > 0 ? `含 ${Number(nodes.demo ?? 0)} 个演示节点` : '真实探针在线数'} tone={Number(nodes.online ?? 0) > 0 ? 'ok' : 'neutral'} loading={statsQ.isLoading} />
        <StatCard label="近 24h 批次" value={Number(batches.total ?? 0)} unit="个" icon={<Boxes size={16} />} hint={`入库 ${Number(batches.applied ?? 0)} · 重复 ${Number(batches.duplicate ?? 0)} · 失败 ${Number(batches.failed ?? 0)}`} tone={Number(batches.failed ?? 0) > 0 ? 'gold' : 'cyan'} loading={statsQ.isLoading} />
        <StatCard label="近 24h 入库记录" value={formatNumber(recordTotal)} unit="条" icon={<Database size={16} />} hint="流量 / DNS / TLS / 文件 / 告警 / 日志" tone="gold" loading={statsQ.isLoading} />
        <StatCard label="近 24h 接收数据" value={formatBytes(Number(s.bytes_24h ?? 0))} icon={<FileUp size={16} />} hint="全部探针上报批次字节数" tone="cyan" loading={statsQ.isLoading} />
        <StatCard label="积压 / 丢弃" value={`${formatNumber(Number(s.backlog_total ?? 0))} / ${formatNumber(Number(s.dropped_total ?? 0))}`} icon={Number(s.dropped_total ?? 0) > 0 ? <WifiOff size={16} /> : <Gauge size={16} />} hint="积压为各探针离线缓存待上报条数" tone={Number(s.dropped_total ?? 0) > 0 || Number(s.backlog_total ?? 0) > 0 ? 'gold' : 'neutral'} loading={statsQ.isLoading} />
      </div>

      <Tabs value={active} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="overview">中心概览</TabsTrigger>
          <TabsTrigger value="nodes">探针节点</TabsTrigger>
          <TabsTrigger value="commands">命令记录</TabsTrigger>
          <TabsTrigger value="batches">入库批次</TabsTrigger>
          <TabsTrigger value="tokens">注册令牌</TabsTrigger>
        </TabsList>
        <TabsContent value="overview">
          <div className="space-y-4" data-testid="distributed-overview-tab">
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
              <SectionCard className="xl:col-span-2" title="近 24 小时探针入库记录" description="仅统计由探针上报（probe_id 非空 / source_name 以 probe: 开头）的记录数，不含本机直采数据。" padding="sm">
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                  {Object.entries(DATA_TYPE_LABEL).map(([key, label]) => {
                    const icons: Record<string, JSX.Element> = { flows: <Activity size={15} />, dns: <Globe2 size={15} />, tls: <ShieldCheck size={15} />, files: <FileUp size={15} />, alerts: <Gauge size={15} />, logs: <Database size={15} /> };
                    return (
                      <div key={key} className="flex items-center justify-between gap-2 rounded-md border border-line-2 bg-bg-inset px-3 py-2.5">
                        <div className="flex items-center gap-2 text-small text-ink-2">{icons[key] ?? <Database size={15} />}<span>{label}</span></div>
                        <span className="font-mono text-h3 font-semibold text-ink-1">{formatNumber(Number(records[key] ?? 0))}</span>
                      </div>
                    );
                  })}
                </div>
                <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-ink-3">
                  <span>批次处理：已入库 {Number(batches.applied ?? 0)} · 重复跳过 {Number(batches.duplicate ?? 0)} · 部分成功 {Number(batches.partial ?? 0)} · 失败 {Number(batches.failed ?? 0)}</span>
                  <span>最近批次时间：{s.last_batch_at ? formatDateTime(s.last_batch_at) : '暂无'}</span>
                </div>
              </SectionCard>
              <SectionCard title="接入与续传流程" description="探针中心侧只负责接入与统计，数据面通过 /api/v1/probe 协议上报。" padding="sm">
                <ol className="space-y-2.5 text-small text-ink-2">
                  <li className="flex gap-2"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line-3 font-mono text-[11px] text-ink-1">1</span><div><div className="font-medium text-ink-1">签发注册令牌</div><div className="text-[12px] text-ink-3">管理员在「注册令牌」页签生成带有效期与次数的令牌（仅显示一次）。</div></div></li>
                  <li className="flex gap-2"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line-3 font-mono text-[11px] text-ink-1">2</span><div><div className="font-medium text-ink-1">探针注册</div><div className="text-[12px] text-ink-3">探针调用 POST /api/v1/probe/enroll（X-Enrollment-Token），获得节点凭证后周期上报心跳。</div></div></li>
                  <li className="flex gap-2"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line-3 font-mono text-[11px] text-ink-1">3</span><div><div className="font-medium text-ink-1">配置下发</div><div className="text-[12px] text-ink-3">中心修改采集网卡/BPF/采样率后配置版本 +1 并自动入队 reload_config 命令。</div></div></li>
                  <li className="flex gap-2"><span className="mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border border-line-3 font-mono text-[11px] text-ink-1">4</span><div><div className="font-medium text-ink-1">离线缓存与幂等入库</div><div className="text-[12px] text-ink-3">探针本地队列断网续传；批次按 batch_id 幂等去重，记录按自然键 upsert。</div></div></li>
                </ol>
                <div className="mt-3 flex flex-wrap gap-1.5"><Tag tone="cyan">流量</Tag><Tag tone="cyan">DNS</Tag><Tag tone="cyan">TLS</Tag><Tag tone="cyan">文件</Tag><Tag tone="cyan">告警</Tag><Tag tone="cyan">日志</Tag></div>
              </SectionCard>
            </div>
            {Number(nodes.total ?? 0) === 0 ? (
              <SectionCard title="开始使用" description="尚未有任何探针节点接入。" padding="md">
                <div className="flex flex-wrap items-center gap-3">
                  <Button icon={<Server size={14} />} onClick={() => setTab('tokens')}>签发注册令牌</Button>
                  <Button variant="secondary" icon={<RadioTower size={14} />} onClick={() => setTab('nodes')}>查看探针节点</Button>
                  <span className="text-caption text-ink-3">参考 docs/API.md 的 Probe 协议与 docs/ARCHITECTURE.md 的分布式部署说明，在探针端运行 agent 并完成注册。</span>
                </div>
              </SectionCard>
            ) : (
              <SectionCard title="节点状态一览" description="点击「管理节点」进入探针节点页签查看心跳、积压、同步游标与命令回执。" padding="sm" actions={<Button size="sm" variant="secondary" onClick={() => setTab('nodes')}>管理节点</Button>}>
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-5">
                  {[['online', '在线', 'ok'], ['offline', '离线', 'neutral'], ['degraded', '降级', 'gold'], ['disabled', '已禁用', 'neutral'], ...(isReleaseEdition ? [] : [['demo', '演示节点', 'gold']])].map(([key, label, tone]) => (
                    <div key={key} className="flex items-center justify-between rounded-md border border-line-2 bg-bg-inset px-3 py-2"><span className="flex items-center gap-1.5 text-small text-ink-2"><Tag tone={tone as 'ok' | 'neutral' | 'gold'}>{label}</Tag></span><span className="font-mono text-h3 font-semibold text-ink-1">{Number(nodes[key] ?? 0)}</span></div>
                  ))}
                </div>
              </SectionCard>
            )}
          </div>
        </TabsContent>
        <TabsContent value="nodes"><NodesTab onOpenCommands={() => setTab('commands')} /></TabsContent>
        <TabsContent value="commands"><CommandsTab /></TabsContent>
        <TabsContent value="batches"><BatchesTab /></TabsContent>
        <TabsContent value="tokens"><TokensTab /></TabsContent>
      </Tabs>

      <DeployGuideDrawer
        open={guideOpen}
        onOpenChange={setGuideOpen}
        onGoTokens={() => { setGuideOpen(false); setTab('tokens'); }}
        onGoNodes={() => { setGuideOpen(false); setTab('nodes'); }}
      />
    </div>
  );
}