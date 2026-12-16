// 分布式探针 · 命令记录：筛选、详情与回执结果
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { RefreshCw, Send } from 'lucide-react';
import { Button, CodeViewer, DataTable, DescriptionList, Drawer, Select, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner } from '@/components/ops/common';
import { distributedApi } from '@/api/ops/distributed';
import { errorMessage } from '@/api/client';
import { useListQuery } from '@/hooks/useListQuery';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { COMMAND_LABEL, COMMAND_STATUS } from './NodesTab';

const FILTER_DEFAULTS = { node_id: '', status: '', command: '' };
const SORT_MAP = { issued_at: 'issued_at', expires_at: 'expires_at', id: 'id' };

export default function CommandsTab({ initialNodeId = '' }: { initialNodeId?: string }) {
  const [nodeFilter, setNodeFilter] = useState(initialNodeId);
  const list = useListQuery({ ...FILTER_DEFAULTS, node_id: nodeFilter || FILTER_DEFAULTS.node_id }, { defaultSort: '-issued_at' });
  const query = useQuery({ queryKey: ['ops', 'distributed', 'commands', list.query], queryFn: () => distributedApi.commands(list.query), refetchInterval: 20_000 });
  const items: Record<string, any>[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total = Number(query.data?.total ?? items.length);
  const [detailId, setDetailId] = useState<number | null>(null);
  const detailQ = useQuery({ queryKey: ['ops', 'distributed', 'command', detailId], queryFn: () => distributedApi.command(detailId as number), enabled: detailId != null });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'id', header: 'ID', accessor: 'id', width: 72, cell: (r) => <span className="font-mono text-[12px] text-ink-3">#{String(r.id)}</span> },
    { id: 'command', header: '命令', accessor: 'command', cell: (r) => (<div className="min-w-0"><div className="text-small text-ink-1">{COMMAND_LABEL[String(r.command)] ?? String(r.command)}</div><div className="font-mono text-[11px] text-ink-3">{String(r.command)}</div></div>) },
    { id: 'node_id', header: '目标节点', accessor: 'node_id', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{String(r.node_id ?? '—')}</span> },
    { id: 'status', header: '状态', accessor: 'status', cell: (r) => { const m = COMMAND_STATUS[String(r.status ?? '')] ?? { label: String(r.status ?? '未知'), tone: 'neutral' as const }; return <Tag tone={m.tone}>{m.label}</Tag>; } },
    { id: 'issued_at', header: '下发时间', accessor: 'issued_at', cell: (r) => r.issued_at ? (<div className="min-w-0"><div className="text-small text-ink-2">{formatRelativeTime(r.issued_at)}</div><div className="font-mono text-[11px] text-ink-3">{formatDateTime(r.issued_at)}</div></div>) : <span className="text-ink-4">—</span> },
    { id: 'delivered_at', header: '送达 / 回执', cell: (r) => (<div className="min-w-0 text-[11px] text-ink-3"><div>送达：{r.delivered_at ? formatDateTime(r.delivered_at) : '—'}</div><div>回执：{r.completed_at ? formatDateTime(r.completed_at) : '—'}</div></div>) },
    { id: 'expires_at', header: '有效期至', accessor: 'expires_at', cell: (r) => r.expires_at ? <span className="font-mono text-[11px] text-ink-3">{formatDateTime(r.expires_at)}</span> : <span className="text-ink-4">—</span> },
    { id: 'actions', header: '操作', align: 'right', width: 90, cell: (r) => <Button size="sm" variant="ghost" icon={<Send size={13} />} onClick={(e) => { e.stopPropagation(); setDetailId(Number(r.id)); }}>详情</Button> },
  ], []);

  const detail = detailQ.data ?? (detailId != null ? items.find((i) => Number(i.id) === detailId) : null);
  const statusMeta = detail ? (COMMAND_STATUS[String(detail.status ?? '')] ?? { label: String(detail.status ?? '未知'), tone: 'neutral' as const }) : null;

  return (
    <div className="space-y-4" data-testid="distributed-commands-tab">
      {query.error ? <OpsErrorBanner error={query.error} title="命令记录加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={nodeFilter} onChange={(v) => { setNodeFilter(v); list.setFilter('node_id', v); }} placeholder="按 Node ID 过滤…" className="w-52" />
          <Select aria-label="命令状态筛选" className="w-32" value={list.filters.status} onChange={(e) => list.setFilter('status', e.target.value)}><option value="">全部状态</option>{Object.entries(COMMAND_STATUS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}</Select>
          <Select aria-label="命令类型筛选" className="w-40" value={list.filters.command} onChange={(e) => list.setFilter('command', e.target.value)}><option value="">全部命令</option>{Object.entries(COMMAND_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 条命令</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
          </div>
        </div>
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.id)}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          sorting={list.sorting} onSortingChange={list.makeSortHandler(SORT_MAP)}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          onRowClick={(r) => setDetailId(Number(r.id))}
          emptyTitle="暂无命令记录" emptyDescription="在「探针节点」页签选择节点并点击「命令」即可下发重载配置、立即同步或重启采集等指令。"
        />
      </SectionCard>

      <Drawer open={detailId != null} onOpenChange={(o) => { if (!o) setDetailId(null); }} size="lg" title={detail ? `命令详情 · ${COMMAND_LABEL[String(detail.command)] ?? String(detail.command)} #${String(detail.id)}` : '命令详情'} description={detail ? `目标节点：${String(detail.node_id ?? '—')}` : ''}
        footer={<div className="flex w-full justify-end"><Button size="sm" variant="secondary" onClick={() => void detailQ.refetch()} loading={detailQ.isFetching}>刷新</Button></div>}>
        {detailQ.error && !detail ? <OpsErrorBanner error={detailQ.error} title="命令详情加载失败" /> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">{statusMeta ? <Tag tone={statusMeta.tone}>{statusMeta.label}</Tag> : null}<span className="font-mono text-[11px] text-ink-3">node: {String(detail.node_id ?? '—')}</span></div>
            {detail.error ? <div className="rounded-md border border-[color-mix(in_srgb,var(--tj-cinnabar)_40%,transparent)] bg-[color-mix(in_srgb,var(--tj-cinnabar)_10%,transparent)] px-3 py-2 text-small text-ink-1"><span className="font-medium">执行错误：</span>{String(detail.error)}</div> : null}
            <DescriptionList columns={2} items={[
              { label: '命令 ID', value: `#${String(detail.id)}`, mono: true },
              { label: '命令类型', value: COMMAND_LABEL[String(detail.command)] ?? String(detail.command) },
              { label: '下发时间', value: formatDateTime(detail.issued_at) },
              { label: '有效期至', value: formatDateTime(detail.expires_at) },
              { label: '送达时间', value: detail.delivered_at ? formatDateTime(detail.delivered_at) : '—' },
              { label: '完成时间', value: detail.completed_at ? formatDateTime(detail.completed_at) : '—' },
              { label: '回执时间', value: detail.acked_at ? formatDateTime(detail.acked_at) : '—' },
              { label: '下发人 ID', value: detail.issued_by != null ? `#${String(detail.issued_by)}` : '系统' },
            ]} />
            <div><div className="mb-1.5 text-caption font-medium text-ink-2">命令参数 (payload)</div><CodeViewer code={JSON.stringify(detail.payload ?? {}, null, 2)} language="json" maxHeight={200} /></div>
            <div><div className="mb-1.5 text-caption font-medium text-ink-2">回执结果 (result)</div><CodeViewer code={JSON.stringify(detail.result ?? {}, null, 2)} language="json" maxHeight={260} /></div>
          </div>
        ) : (!detailQ.isLoading ? <div className="py-8 text-center text-ink-3">未找到该命令记录。</div> : null)}
      </Drawer>
    </div>
  );
}
