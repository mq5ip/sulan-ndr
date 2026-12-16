// 分布式探针 · 入库批次：筛选、明细与错误信息
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Database, RefreshCw } from 'lucide-react';
import { Button, CodeViewer, DataTable, DateRangePicker, DescriptionList, Drawer, Select, Tag, type DataTableColumn, type TimeRangeValue } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { OpsErrorBanner } from '@/components/ops/common';
import { distributedApi } from '@/api/ops/distributed';
import { errorMessage } from '@/api/client';
import { useListQuery } from '@/hooks/useListQuery';
import { formatBytes, formatDateTime, formatNumber, formatRelativeTime, quickRangeToIso, type QuickRangeKey } from '@/lib/format';
import { BATCH_STATUS, DATA_TYPE_LABEL } from './NodesTab';

const FILTER_DEFAULTS = { node_id: '', data_type: '', status: '' };
const STATUS_OPTIONS = ['received', 'processing', 'applied', 'duplicate', 'partial', 'failed'];

export default function BatchesTab() {
  const list = useListQuery(FILTER_DEFAULTS, {});
  const [range, setRange] = useState<TimeRangeValue>(() => quickRangeToIso('7d' as QuickRangeKey));
  const params = useMemo(() => ({ ...list.query, start: range.start, end: range.end }), [list.query, range.start, range.end]);
  const query = useQuery({ queryKey: ['ops', 'distributed', 'batches', params], queryFn: () => distributedApi.batches(params), refetchInterval: 30_000 });
  const items: Record<string, any>[] = Array.isArray(query.data?.items) ? query.data.items : [];
  const total = Number(query.data?.total ?? items.length);
  const [detailId, setDetailId] = useState<number | null>(null);
  const detailQ = useQuery({ queryKey: ['ops', 'distributed', 'batch', detailId], queryFn: () => distributedApi.batch(detailId as number), enabled: detailId != null });

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'id', header: 'ID', width: 64, cell: (r) => <span className="font-mono text-[12px] text-ink-3">#{String(r.id)}</span> },
    { id: 'batch_id', header: '批次 ID', cell: (r) => <div className="min-w-0 max-w-[220px]"><div className="truncate font-mono text-[12px] text-ink-1" title={String(r.batch_id ?? '')}>{String(r.batch_id ?? '—')}</div><div className="truncate font-mono text-[11px] text-ink-3">{String(r.checksum_sha256 ?? '').slice(0, 16)}{r.checksum_sha256 ? '…' : ''}</div></div> },
    { id: 'node_id', header: '来源节点', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{String(r.node_id ?? '—')}</span> },
    { id: 'data_type', header: '数据类型', cell: (r) => <Tag tone="cyan">{DATA_TYPE_LABEL[String(r.data_type)] ?? String(r.data_type)}</Tag> },
    { id: 'status', header: '处理状态', cell: (r) => { const m = BATCH_STATUS[String(r.status ?? '')] ?? { label: String(r.status ?? '未知'), tone: 'neutral' as const }; return <Tag tone={m.tone}>{m.label}</Tag>; } },
    {
      id: 'records', header: '记录数', align: 'right',
      cell: (r) => (<div className="min-w-0 text-right"><div className="font-mono text-small text-ink-1">{formatNumber(Number(r.record_count ?? 0))}</div><div className="font-mono text-[11px] text-ink-3">入库 {formatNumber(Number(r.applied_count ?? 0))} · 重复 {formatNumber(Number(r.duplicate_count ?? 0))} · 失败 {formatNumber(Number(r.failed_count ?? 0))}</div></div>),
    },
    { id: 'byte_size', header: '大小', align: 'right', cell: (r) => <span className="font-mono text-[12px] text-ink-2">{formatBytes(Number(r.byte_size ?? 0))}</span> },
    { id: 'received_at', header: '接收时间', cell: (r) => r.received_at ? (<div className="min-w-0"><div className="text-small text-ink-2">{formatRelativeTime(r.received_at)}</div><div className="font-mono text-[11px] text-ink-3">{formatDateTime(r.received_at)}</div></div>) : <span className="text-ink-4">—</span> },
    { id: 'actions', header: '操作', align: 'right', width: 84, cell: (r) => <Button size="sm" variant="ghost" onClick={(e) => { e.stopPropagation(); setDetailId(Number(r.id)); }}>详情</Button> },
  ], []);

  const detail = detailQ.data ?? (detailId != null ? items.find((i) => Number(i.id) === detailId) : null);

  return (
    <div className="space-y-4" data-testid="distributed-batches-tab">
      {query.error ? <OpsErrorBanner error={query.error} title="批次列表加载失败" onRetry={() => void query.refetch()} /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <DateRangePicker start={range.start} end={range.end} onChange={setRange} quickOnly disabled={query.isFetching} />
          <Select aria-label="数据类型筛选" className="w-32" value={list.filters.data_type} onChange={(e) => list.setFilter('data_type', e.target.value)}><option value="">全部类型</option>{Object.entries(DATA_TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
          <Select aria-label="批次状态筛选" className="w-32" value={list.filters.status} onChange={(e) => list.setFilter('status', e.target.value)}><option value="">全部状态</option>{STATUS_OPTIONS.map((s) => <option key={s} value={s}>{BATCH_STATUS[s]?.label ?? s}</option>)}</Select>
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 个批次</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={query.isFetching} onClick={() => void query.refetch()}>刷新</Button>
          </div>
        </div>
        <DataTable
          columns={columns} data={items} rowKey={(r) => String(r.id)}
          loading={query.isLoading} error={query.error ? errorMessage(query.error, '加载失败') : null} onRetry={() => void query.refetch()}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          onRowClick={(r) => setDetailId(Number(r.id))}
          emptyTitle="所选时间范围内暂无入库批次" emptyDescription="探针通过 /api/v1/probe/ingest/* 上报的流量、DNS、TLS、文件、告警与日志批次会在此显示处理结果。可切换时间范围查看。"
        />
      </SectionCard>

      <Drawer open={detailId != null} onOpenChange={(o) => { if (!o) setDetailId(null); }} size="lg" title={detail ? `批次详情 · #${String(detail.id)}` : '批次详情'} description={detail ? `来源节点：${String(detail.node_id ?? '—')}` : ''}
        footer={<div className="flex w-full justify-end"><Button size="sm" variant="secondary" onClick={() => void detailQ.refetch()} loading={detailQ.isFetching}>刷新</Button></div>}>
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-2">{(() => { const m = BATCH_STATUS[String(detail.status ?? '')] ?? { label: String(detail.status ?? '未知'), tone: 'neutral' as const }; return <Tag tone={m.tone}>{m.label}</Tag>; })()}<Tag tone="cyan">{DATA_TYPE_LABEL[String(detail.data_type)] ?? String(detail.data_type)}</Tag><span className="font-mono text-[11px] text-ink-3">seq {detail.seq_start ?? '—'} → {detail.seq_end ?? '—'}</span></div>
            <DescriptionList columns={2} items={[
              { label: '批次 ID', value: detail.batch_id || '—', mono: true, span: 2 },
              { label: '校验和 (SHA-256)', value: detail.checksum_sha256 || '—', mono: true, span: 2 },
              { label: '记录总数', value: formatNumber(Number(detail.record_count ?? 0)) },
              { label: '字节大小', value: formatBytes(Number(detail.byte_size ?? 0)) },
              { label: '入库 / 重复 / 失败', value: `${formatNumber(Number(detail.applied_count ?? 0))} / ${formatNumber(Number(detail.duplicate_count ?? 0))} / ${formatNumber(Number(detail.failed_count ?? 0))}` },
              { label: '序号区间', value: `${detail.seq_start ?? '—'} → ${detail.seq_end ?? '—'}`, mono: true },
              { label: '接收时间', value: formatDateTime(detail.received_at) },
              { label: '处理完成', value: detail.processed_at ? formatDateTime(detail.processed_at) : '—' },
            ]} />
            {detail.error ? (<div><div className="mb-1.5 text-caption font-medium text-ink-2">错误信息</div><CodeViewer code={String(detail.error)} language="text" maxHeight={220} /></div>) : null}
            <div><div className="mb-1.5 text-caption font-medium text-ink-2">原始记录</div><CodeViewer code={JSON.stringify(detail, null, 2)} language="json" maxHeight={280} /></div>
          </div>
        ) : (!detailQ.isLoading ? <div className="py-8 text-center text-ink-3">未找到该批次。</div> : null)}
      </Drawer>
    </div>
  );
}
