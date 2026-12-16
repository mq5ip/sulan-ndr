// 投递记录：通知发送明细、失败原因与手动重试
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, RotateCcw } from 'lucide-react';
import {
  Banner, Button, CodeBlock, DataTable, DateRangePicker, DescriptionList, Drawer, Select, Tag, type DataTableColumn,
} from '@/components/ui';
import { SectionCard, Timeline } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton } from '@/components/ops/common';
import { notificationsApi } from '@/api/ops/notifications';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { toast } from '@/stores/toast';

const STATUSES = ['pending', 'sent', 'failed', 'suppressed', 'retrying'];
const STATUS_LABEL: Record<string, string> = { pending: '待发送', sent: '已发送', failed: '发送失败', suppressed: '已抑制', retrying: '重试中' };
const STATUS_TONE: Record<string, 'ok' | 'cinnabar' | 'gold' | 'neutral' | 'cyan'> = { pending: 'neutral', sent: 'ok', failed: 'cinnabar', suppressed: 'gold', retrying: 'cyan' };
const EVENT_TYPES = ['alert.created', 'alert.updated', 'incident.created', 'incident.updated', 'incident.escalated', 'response.action.success', 'response.action.failed', 'response.action.pending_approval', 'log_source.error', 'probe.offline', 'broadcast.created'];
const SYSTEM_EVENTS = ['notification.test', 'channel.test', 'route.test'];

function isoDaysAgo(days: number): string { return new Date(Date.now() - days * 86400_000).toISOString(); }

export function DeliveriesTab() {
  const qc = useQueryClient();
  const [range, setRange] = useState<{ start: string; end: string }>(() => ({ start: isoDaysAgo(7), end: new Date().toISOString() }));
  const [channelId, setChannelId] = useState('');
  const [routeId, setRouteId] = useState('');
  const [status, setStatus] = useState('');
  const [eventType, setEventType] = useState('');
  const [refType, setRefType] = useState('');
  const [refId, setRefId] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [selectedId, setSelectedId] = useState<number | null>(null);

  const query = useMemo(() => {
    const p: Record<string, any> = { page, page_size: pageSize, start: range.start, end: range.end };
    if (channelId) p.channel_id = Number(channelId);
    if (routeId) p.route_id = Number(routeId);
    if (status) p.status = status;
    if (eventType) p.event_type = eventType;
    if (refType) p.ref_type = refType;
    if (refId.trim()) p.ref_id = refId.trim();
    return p;
  }, [page, pageSize, range, channelId, routeId, status, eventType, refType, refId]);
  const listQuery = useQuery({ queryKey: ['ops', 'notifications', 'deliveries', query], queryFn: () => notificationsApi.deliveries(query) });
  const channelsQuery = useQuery({ queryKey: ['ops', 'notifications', 'channels', 'options'], queryFn: () => notificationsApi.channels({ page: 1, page_size: 100 }) });
  const routesQuery = useQuery({ queryKey: ['ops', 'notifications', 'routes', 'options'], queryFn: () => notificationsApi.routes({ page: 1, page_size: 100 }) });
  const channels: Record<string, any>[] = Array.isArray(channelsQuery.data?.items) ? channelsQuery.data.items : [];
  const routes: Record<string, any>[] = Array.isArray(routesQuery.data?.items) ? routesQuery.data.items : [];
  const rows: Record<string, any>[] = Array.isArray(listQuery.data?.items) ? listQuery.data.items : [];
  const total: number = listQuery.data?.total ?? 0;
  const channelName = (id: unknown) => { const c = channels.find((x) => Number(x.id) === Number(id)); return c ? String(c.name) : id != null ? `渠道 #${id}` : '—'; };
  const routeName = (id: unknown) => { if (id == null) return '—'; const r = routes.find((x) => Number(x.id) === Number(id)); return r ? String(r.name) : `路由 #${id}`; };

  const detailQuery = useQuery({ queryKey: ['ops', 'notifications', 'delivery', selectedId], queryFn: () => notificationsApi.delivery(Number(selectedId)), enabled: selectedId != null });
  const detail: Record<string, any> | null = detailQuery.data ?? rows.find((r) => Number(r.id) === selectedId) ?? null;

  const retryMut = useMutation({
    mutationFn: (id: number) => notificationsApi.retryDelivery(id),
    onSuccess: () => { toast.success('已重新入队投递'); void qc.invalidateQueries({ queryKey: ['ops', 'notifications'] }); },
    onError: (e) => toast.error(errorMessage(e, '重试失败')),
  });

  const hasFilter = Boolean(channelId || routeId || status || eventType || refType || refId);
  const resetFilters = () => { setChannelId(''); setRouteId(''); setStatus(''); setEventType(''); setRefType(''); setRefId(''); setPage(1); };

  const columns = useMemo<DataTableColumn<Record<string, any>>[]>(() => [
    { id: 'created_at', header: '时间', width: 170, cell: (r) => <span className="font-mono text-[12px] text-ink-2" title={String(r.created_at ?? '')}>{formatDateTime(r.created_at)}</span> },
    { id: 'event', header: '事件 / 标题', cell: (r) => (<div className="min-w-0"><div className="truncate font-mono text-[12px] text-ink-1">{r.event_type ?? '—'}</div><div className="truncate text-[11px] text-ink-3" title={String(r.title ?? '')}>{r.title || '—'}</div></div>) },
    { id: 'channel', header: '渠道', width: 150, cell: (r) => (<div className="min-w-0"><div className="truncate text-[12px] text-ink-1">{channelName(r.channel_id)}</div><div className="truncate text-[11px] text-ink-3">{routeName(r.route_id)}</div></div>) },
    { id: 'status', header: '状态', width: 110, cell: (r) => (<div className="flex items-center gap-1"><Tag tone={STATUS_TONE[r.status] ?? 'neutral'}>{STATUS_LABEL[r.status] ?? r.status}</Tag>{Number(r.attempts) > 0 ? <span className="text-[11px] text-ink-3">×{r.attempts}</span> : null}</div>) },
    { id: 'response', header: '响应 / 错误', width: 200, cell: (r) => (<div className="min-w-0 text-[12px]">{r.response_code != null ? <span className="font-mono text-ink-2">HTTP {r.response_code}</span> : <span className="text-ink-3">—</span>}<div className="truncate text-[11px] text-ink-3" title={String(r.error ?? r.response_body ?? '')}>{r.error || r.response_body || ''}</div></div>) },
  ], [channels, routes]);

  const detailItems = detail ? [
    { label: '投递 ID', value: `#${detail.id}`, mono: true },
    { label: '状态', value: <Tag tone={STATUS_TONE[detail.status] ?? 'neutral'}>{STATUS_LABEL[detail.status] ?? detail.status}</Tag> },
    { label: '事件类型', value: String(detail.event_type ?? '—'), mono: true },
    { label: '标题', value: String(detail.title ?? '—') },
    { label: '渠道', value: channelName(detail.channel_id) },
    { label: '路由', value: routeName(detail.route_id) },
    { label: '关联对象', value: detail.ref_type || detail.ref_id ? `${detail.ref_type ?? '—'} #${detail.ref_id ?? '—'}` : '—', mono: true },
    { label: '尝试次数', value: String(detail.attempts ?? 0), mono: true },
    { label: 'HTTP 状态码', value: detail.response_code != null ? String(detail.response_code) : '—', mono: true },
    { label: '创建时间', value: formatDateTime(detail.created_at), mono: true },
    { label: '发送时间', value: detail.sent_at ? formatDateTime(detail.sent_at) : '—', mono: true },
    { label: '下次重试', value: detail.next_retry_at ? formatDateTime(detail.next_retry_at) : '—', mono: true },
  ] : [];

  const detailTimeline = detail ? [
    { id: 'created', time: String(detail.created_at ?? ''), title: '投递创建', description: `事件 ${detail.event_type ?? '—'} → ${channelName(detail.channel_id)}` },
    ...(detail.sent_at ? [{ id: 'sent', time: String(detail.sent_at), title: detail.status === 'sent' ? '投递成功' : '最近一次发送', description: detail.response_code != null ? `HTTP ${detail.response_code}` : undefined, tone: detail.status === 'sent' ? 'ok' as const : 'warn' as const }] : []),
    ...(detail.error ? [{ id: 'error', time: String(detail.updated_at ?? detail.created_at ?? ''), title: '最近错误', description: String(detail.error), tone: 'danger' as const }] : []),
    ...(detail.next_retry_at ? [{ id: 'next', time: String(detail.next_retry_at), title: '计划重试', description: `第 ${Number(detail.attempts ?? 0) + 1} 次尝试` }] : []),
  ] : [];

  return (
    <div className="space-y-4">
      {listQuery.error ? <OpsErrorBanner error={listQuery.error} onRetry={() => void listQuery.refetch()} title="投递记录加载失败" /> : null}
      <SectionCard padding="none">
        <div className="space-y-2 border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <Select aria-label="渠道" className="w-40" value={channelId} onChange={(e) => { setChannelId(e.target.value); setPage(1); }}><option value="">全部渠道</option>{channels.map((c) => <option key={c.id} value={String(c.id)}>{c.name}</option>)}</Select>
            <Select aria-label="路由" className="w-40" value={routeId} onChange={(e) => { setRouteId(e.target.value); setPage(1); }}><option value="">全部路由</option>{routes.map((r) => <option key={r.id} value={String(r.id)}>{r.name}</option>)}</Select>
            <Select aria-label="投递状态" className="w-32" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}><option value="">全部状态</option>{STATUSES.map((s) => <option key={s} value={s}>{STATUS_LABEL[s]}</option>)}</Select>
            <Select aria-label="事件类型" className="w-48" value={eventType} onChange={(e) => { setEventType(e.target.value); setPage(1); }}><option value="">全部事件</option>{[...EVENT_TYPES, ...SYSTEM_EVENTS].map((ev) => <option key={ev} value={ev}>{ev}</option>)}</Select>
            <Select aria-label="关联类型" className="w-32" value={refType} onChange={(e) => { setRefType(e.target.value); setPage(1); }}><option value="">全部对象</option><option value="alert">告警</option><option value="incident">事件</option><option value="broadcast">播报</option><option value="response_action">响应动作</option></Select>
            <FilterSearchInput value={refId} onChange={(v) => { setRefId(v); setPage(1); }} placeholder="关联对象 ID" className="w-40" />
            <DateRangePicker start={range.start} end={range.end} onChange={(r) => { setRange(r); setPage(1); }} />
            {hasFilter ? <Button size="sm" variant="ghost" onClick={resetFilters}>重置筛选</Button> : null}
            <div className="ml-auto flex items-center gap-2">
              <span className="text-caption text-ink-3">共 {total} 条投递</span>
              <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={listQuery.isFetching} onClick={() => void listQuery.refetch()}>刷新</Button>
            </div>
          </div>
          <div className="text-[11px] text-ink-3">默认展示最近 7 天的投递记录；可调整时间范围或按渠道 / 路由 / 状态过滤。</div>
        </div>
        <DataTable columns={columns} data={rows} rowKey={(r) => String(r.id)} loading={listQuery.isLoading} error={listQuery.error ? errorMessage(listQuery.error, '加载失败') : null} onRetry={() => void listQuery.refetch()} onRowClick={(r) => setSelectedId(Number(r.id))}
          emptyTitle="时间范围内没有投递记录" emptyDescription="当路由命中的事件触发通知后，投递结果会展示在这里，包含响应码与失败原因。"
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
        />
      </SectionCard>

      <Drawer open={selectedId != null} onOpenChange={(o) => { if (!o) setSelectedId(null); }} title={detail ? `投递详情 · #${detail.id}` : '投递详情'} description="投递请求、响应体与失败原因" size="lg"
        headerExtra={detail && (detail.status === 'failed' || detail.status === 'retrying') ? (<RoleButton minRole="admin" size="sm" icon={<RotateCcw size={13} />} loading={retryMut.isPending} onClick={() => retryMut.mutate(Number(detail.id))} deniedTip="仅管理员可以重试投递">重试投递</RoleButton>) : undefined}>
        {detailQuery.error ? <Banner tone="danger">详情加载失败：{errorMessage(detailQuery.error, '加载失败')}</Banner> : null}
        {detail ? (
          <div className="space-y-4">
            {detail.error ? <Banner tone="danger">最近一次发送失败：{String(detail.error)}</Banner> : null}
            <DescriptionList items={detailItems} columns={2} />
            <div>
              <div className="mb-1.5 text-[12px] font-medium tracking-wide text-ink-1">请求载荷（payload）</div>
              <CodeBlock code={JSON.stringify(detail.payload ?? {}, null, 2)} language="json" maxHeight={260} wrap />
            </div>
            {detail.response_body ? (
              <div>
                <div className="mb-1.5 text-[12px] font-medium tracking-wide text-ink-1">响应体</div>
                <CodeBlock code={String(detail.response_body)} language="text" maxHeight={180} wrap />
              </div>
            ) : null}
            <div>
              <div className="mb-1.5 text-[12px] font-medium tracking-wide text-ink-1">投递时间线</div>
              <Timeline items={detailTimeline} />
            </div>
          </div>
        ) : detailQuery.isLoading ? <div className="text-body text-ink-3">正在加载投递详情…</div> : null}
      </Drawer>
    </div>
  );
}
