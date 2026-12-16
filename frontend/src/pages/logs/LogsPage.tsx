// 日志接入：日志源 / 日志检索 / 导入
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Database, FileInput, RefreshCw, ScrollText, Server } from 'lucide-react';
import { Button, Stat, Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui';
import { PageHeader, SectionCard } from '@/components/domain';
import { useTabParam } from '@/hooks/useUrlParam';
import { logsApi } from '@/api/ops/logs';
import { LogsSourcesTab } from './LogsSourcesTab';
import { LogsEntriesTab } from './LogsEntriesTab';
import { LogsImportTab } from './LogsImportTab';

export default function LogsPage() {
  const [tab, setTab] = useTabParam('sources');
  const [entrySourceId, setEntrySourceId] = useState<number | null>(null);

  const statsQuery = useQuery({ queryKey: ['ops', 'logs', 'stats'], queryFn: () => logsApi.stats(), refetchInterval: 30_000 });
  const stats = (statsQuery.data ?? {}) as Record<string, any>;
  const bySeverity = (stats.by_severity ?? {}) as Record<string, number>;
  const bySource: Record<string, any>[] = Array.isArray(stats.by_source) ? stats.by_source : [];
  const critical = Number(bySeverity.critical ?? 0);
  const high = Number(bySeverity.high ?? 0);
  const medium = Number(bySeverity.medium ?? 0);

  const goEntries = (sourceId: number | null) => { setEntrySourceId(sourceId); setTab('entries'); };

  return (
    <div className="space-y-4">
      <PageHeader
        icon={<ScrollText size={20} />}
        title="日志接入"
        description="接入边界设备、主机与应用日志，统一解析入库，与告警、资产和流记录融合检索。"
        breadcrumb={[{ label: '平台运维' }, { label: '日志接入' }]}
        meta={<>GET /api/v1/logs · syslog UDP/TCP · HTTP 推送 · 文件采集 · 离线导入</>}
        actions={<Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={statsQuery.isFetching} onClick={() => void statsQuery.refetch()}>刷新统计</Button>}
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Stat label="已入库日志" value={String(stats.total ?? 0)} unit="条" icon={<Database size={16} />} tone="cyan" hint={stats.updated_at ? '统计持续更新' : '尚无日志入库'} loading={statsQuery.isLoading} />
        <Stat label="高危 / 严重级别" value={String(critical + high)} unit="条" icon={<Server size={16} />} tone={critical + high > 0 ? 'cinnabar' : 'cyan'} hint={`严重 ${critical} · 高危 ${high} · 中危 ${medium}`} loading={statsQuery.isLoading} />
        <Stat label="解析失败" value={String(stats.parse_failed ?? 0)} unit="条" icon={<FileInput size={16} />} tone={(stats.parse_failed ?? 0) > 0 ? 'gold' : 'cyan'} hint="未识别格式的日志行数" loading={statsQuery.isLoading} />
        <Stat label="产生日志的源" value={String(bySource.length)} unit="个" icon={<ScrollText size={16} />} tone="simulated" hint={bySource.slice(0, 2).map((s) => `${s.source_name ?? s.name ?? (s.source_id != null ? '#' + s.source_id : '未知来源')}`).join('、') || '尚无来源贡献日志'} loading={statsQuery.isLoading} />
      </div>

      <Tabs value={tab} onValueChange={setTab}>
        <TabsList>
          <TabsTrigger value="sources">日志源</TabsTrigger>
          <TabsTrigger value="entries">日志检索</TabsTrigger>
          <TabsTrigger value="import">导入与预览</TabsTrigger>
        </TabsList>
        <TabsContent value="sources">
          <LogsSourcesTab onViewEntries={(id) => goEntries(id)} />
        </TabsContent>
        <TabsContent value="entries">
          <LogsEntriesTab sourceId={entrySourceId} onSourceChange={setEntrySourceId} />
        </TabsContent>
        <TabsContent value="import">
          <LogsImportTab onGoEntries={(id) => goEntries(id)} />
        </TabsContent>
      </Tabs>
    </div>
  );
}
