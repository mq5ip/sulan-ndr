// 采集与解析：抓包任务、接口、PCAP 库、会话流、DNS/TLS 与还原文件
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Database, FileArchive, FileText, Network, RadioTower, RefreshCw, Waves } from 'lucide-react';
import { Banner, Button, Stat, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui';
import { PageHeader } from '@/components/domain';
import { OpsErrorBanner, useOpsRole } from '@/components/ops/common';
import { useTabParam } from '@/hooks/useUrlParam';
import { captureApi } from '@/api/ops/capture';
import { formatBytes, formatDateTime, formatNumber } from '@/lib/format';
import { useIsReleaseEdition } from '@/lib/edition';
import { CaptureHealthPanel } from './CaptureHealthPanel';
import { TasksTab } from './TasksTab';
import { InterfacesTab } from './InterfacesTab';
import { PcapsTab } from './PcapsTab';
import { FlowsTab } from './FlowsTab';
import { DnsTab } from './DnsTab';
import { TlsTab } from './TlsTab';
import { FilesTab } from './FilesTab';

const CAPTURE_TABS = ['tasks', 'interfaces', 'pcaps', 'flows', 'dns', 'tls', 'files'];

export default function CapturePage() {
  const [rawTab, setRawTab] = useTabParam('tasks');
  const tab = CAPTURE_TABS.includes(rawTab) ? rawTab : 'tasks';
  const { role } = useOpsRole();
  const isReleaseEdition = useIsReleaseEdition();
  const statsQuery = useQuery({ queryKey: ['ops', 'capture', 'stats'], queryFn: () => captureApi.stats(), refetchInterval: 30_000, refetchIntervalInBackground: false });
  const stats = statsQuery.data;
  const setTab = (next: string) => setRawTab(next);
  const [createSignal, setCreateSignal] = useState(0);
  const handleCreateTask = () => { setTab('tasks'); setCreateSignal((n) => n + 1); };

  return (
    <div className="space-y-4" data-testid="capture-page">
      <PageHeader
        icon={<RadioTower size={20} />}
        title="采集与解析"
        description="旁路镜像全流量采集、PCAP 回放解析、会话流与协议元数据（DNS/TLS）及文件还原统一工作台。"
        breadcrumb={[{ label: '监测作战' }, { label: '采集与解析' }]}
        meta={<>GET /api/v1/capture · 任务 / 接口 / PCAP 库 / 会话流 / DNS / TLS / 还原文件 · {role === 'viewer' ? '只读角色' : '可操作角色'}</>}
        actions={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={statsQuery.isFetching} onClick={() => void statsQuery.refetch()}>刷新统计</Button>}
      />

      {statsQuery.error ? <OpsErrorBanner error={statsQuery.error} onRetry={() => void statsQuery.refetch()} title="采集统计加载失败" /> : null}
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4" data-testid="capture-stats">
        <Stat label="会话流总数" value={formatNumber(stats?.flows_total ?? 0)} unit="条" icon={<Waves size={16} />} tone="cyan" hint={`近 24 小时 ${formatNumber(stats?.flows_24h ?? 0)} 条${stats?.last_flow_at ? ` · 最近 ${formatDateTime(stats.last_flow_at)}` : ''}`} loading={statsQuery.isLoading} />
        <Stat label="PCAP 文件" value={formatNumber(stats?.pcap_files_total ?? 0)} unit="个" icon={<FileArchive size={16} />} tone="gold" hint={`占用 ${formatBytes(stats?.pcap_bytes_total ?? 0)} · 支持上传/回放/下载`} loading={statsQuery.isLoading} />
        <Stat label="协议与文件解析" value={formatNumber(stats?.files_total ?? 0)} unit="个文件" icon={<FileText size={16} />} tone="simulated" hint={`DNS ${formatNumber(stats?.dns_24h ?? 0)} 条 · TLS ${formatNumber(stats?.tls_24h ?? 0)} 条（近 24h）`} loading={statsQuery.isLoading} />
        <Stat label="运行中的采集任务" value={formatNumber(stats?.active_tasks ?? 0)} unit="个" icon={<Database size={16} />} tone={(stats?.active_tasks ?? 0) > 0 ? 'ok' : 'neutral'} hint={stats?.last_packet_at ? `最近抓包 ${formatDateTime(stats.last_packet_at)}` : '当前无活动任务'} loading={statsQuery.isLoading} />
      </div>

      <Banner tone="info">
        {isReleaseEdition
          ? '采集任务支持旁路实时（live）与 PCAP 回放（replay）；无抓包权限或非 Linux 环境自动降级处理，不执行真实抓包。所有流量解析在服务端完成。'
          : '采集任务支持旁路实时（live）、PCAP 回放（replay）与演示（demo）模式；无抓包权限或非 Linux 环境自动降级或模拟执行，不执行真实抓包。所有流量解析在服务端完成。'}
      </Banner>

      <CaptureHealthPanel
        onCreateTask={handleCreateTask}
        onGoTasks={() => setTab('tasks')}
        onGoInterfaces={() => setTab('interfaces')}
      />

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="tasks">采集任务</TabsTrigger>
          <TabsTrigger value="interfaces">采集接口</TabsTrigger>
          <TabsTrigger value="pcaps">PCAP 库</TabsTrigger>
          <TabsTrigger value="flows">会话流</TabsTrigger>
          <TabsTrigger value="dns">DNS</TabsTrigger>
          <TabsTrigger value="tls">TLS</TabsTrigger>
          <TabsTrigger value="files">还原文件</TabsTrigger>
        </TabsList>
        <TabsContent value="tasks">
          {tab === 'tasks' ? (
            <TasksTab
              onGoInterfaces={() => setTab('interfaces')}
              onGoPcaps={() => setTab('pcaps')}
              createSignal={createSignal}
              onCreateSignalHandled={() => setCreateSignal(0)}
            />
          ) : null}
        </TabsContent>
        <TabsContent value="interfaces">
          {tab === 'interfaces' ? <InterfacesTab onGoTasks={() => setTab('tasks')} onGoPcaps={() => setTab('pcaps')} /> : null}
        </TabsContent>
        <TabsContent value="pcaps">
          {tab === 'pcaps' ? <PcapsTab onGoTasks={() => setTab('tasks')} /> : null}
        </TabsContent>
        <TabsContent value="flows">
          {tab === 'flows' ? <FlowsTab onGoPcaps={() => setTab('pcaps')} /> : null}
        </TabsContent>
        <TabsContent value="dns">
          {tab === 'dns' ? <DnsTab /> : null}
        </TabsContent>
        <TabsContent value="tls">
          {tab === 'tls' ? <TlsTab /> : null}
        </TabsContent>
        <TabsContent value="files">
          {tab === 'files' ? <FilesTab /> : null}
        </TabsContent>
      </Tabs>
    </div>
  );
}
