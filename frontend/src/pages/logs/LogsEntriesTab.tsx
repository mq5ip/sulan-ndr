// 日志检索：统一检索已接入日志，查看原始内容与解析字段
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, RefreshCw, RotateCcw } from 'lucide-react';
import {
  Banner, Button, CodeBlock, DataTable, DateRangePicker, DescriptionList, Drawer, Select, Tag, type DataTableColumn, type TimeRangeValue,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, Dash } from '@/components/ops/common';
import { logsApi } from '@/api/ops/logs';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';

const SEVERITY_LABEL: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息', unknown: '未知' };
const SEVERITY_TONE: Record<string, 'cinnabar' | 'orange' | 'gold' | 'blue' | 'cyan' | 'neutral'> = { critical: 'cinnabar', high: 'orange', medium: 'gold', low: 'blue', info: 'cyan', unknown: 'neutral' };
const PARSE_STATUS_LABEL: Record<string, string> = { parsed: '已解析', failed: '解析失败' };
const LOG_TYPES = ['firewall', 'ids', 'waf', 'auth', 'web', 'database', 'system', 'network', 'application', 'endpoint', 'other'];
const LOG_TYPE_LABEL: Record<string, string> = { firewall: '防火墙', ids: '入侵检测', waf: 'WAF', auth: '认证', web: 'Web', database: '数据库', system: '系统', network: '网络', application: '应用', endpoint: '终端', other: '其他' };

function defaultRange(): TimeRangeValue {
  const end = new Date();
  const start = new Date(end.getTime() - 7 * 24 * 3_600_000);
  return { start: start.toISOString(), end: end.toISOString() };
}

interface EntryRow {
  id: number; source_id?: number | null; source_name?: string | null; received_at?: string | null; event_time?: string | null;
  host?: string | null; device?: string | null; vendor?: string | null; product?: string | null; severity?: string | null; level_raw?: string | null;
  src_ip?: string | null; dst_ip?: string | null; src_port?: number | null; dst_port?: number | null; user_name?: string | null; action?: string | null;
  log_type?: string | null; message?: string | null; parse_status?: string | null; format?: string | null;
}

export function LogsEntriesTab({ sourceId, onSourceChange }: { sourceId: number | null; onSourceChange: (id: number | null) => void }) {
  const [q, setQ] = useState('');
  const [severity, setSeverity] = useState('');
  const [parseStatus, setParseStatus] = useState('');
  const [logType, setLogType] = useState('');
  const [host, setHost] = useState('');
  const [timeOn, setTimeOn] = useState(false);
  const [range, setRange] = useState<TimeRangeValue>(defaultRange);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-event_time');
  const [detailId, setDetailId] = useState<number | null>(null);
  const [exporting, setExporting] = useState<string | null>(null);

  const sourcesQuery = useQuery({ queryKey: ['ops', 'logs', 'sources', 'all'], queryFn: () => logsApi.sources({ page: 1, page_size: 100 }) });
  const sourceOptions: Record<string, any>[] = Array.isArray(sourcesQuery.data?.items) ? sourcesQuery.data.items : [];

  const buildFilters = (includePage: boolean): Record<string, string | number> => {
    const f: Record<string, string | number> = {};
    if (q.trim()) f.q = q.trim();
    if (severity) f.severity = severity;
    if (parseStatus) f.parse_status = parseStatus;
    if (logType) f.log_type = logType;
    if (host.trim()) f.host = host.trim();
    if (sourceId != null) f.source_id = sourceId;
    if (timeOn) { f.start = range.start; f.end = range.end; }
    if (includePage) { f.page = page; f.page_size = pageSize; f.sort = sort; }
    return f;
  };
  const query = useMemo(() => buildFilters(true), [q, severity, parseStatus, logType, host, sourceId, timeOn, range, page, pageSize, sort]);
  const entriesQuery = useQuery({ queryKey: ['ops', 'logs', 'entries', query], queryFn: () => logsApi.entries(query), placeholderData: (prev) => prev });
  const rows: EntryRow[] = Array.isArray(entriesQuery.data?.items) ? entriesQuery.data.items : [];
  const total: number = entriesQuery.data?.total ?? 0;
  const activeFilterCount = [q, severity, parseStatus, logType, host, sourceId != null ? 'source' : ''].filter((v) => v !== '' && v != null).length + (timeOn ? 1 : 0);

  const detailQuery = useQuery({ queryKey: ['ops', 'logs', 'entry', detailId], queryFn: () => logsApi.entry(detailId as number), enabled: detailId !== null });

  const resetFilters = () => {
    setQ(''); setSeverity(''); setParseStatus(''); setLogType(''); setHost(''); setTimeOn(false); onSourceChange(null); setPage(1);
  };
  const onFilterChange = () => setPage(1);

  const handleExport = async (format: 'csv' | 'json') => {
    setExporting(format);
    try {
      const name = await logsApi.export({ ...buildFilters(false), format }, `logs-${Date.now()}.${format}`);
      toast.success(`已导出当前筛选结果（${name}）`);
    } catch (e) { toast.error(errorMessage(e, '导出失败')); } finally { setExporting(null); }
  };

  const columns = useMemo<DataTableColumn<EntryRow>[]>(() => [
    { id: 'event_time', header: '事件时间', sortable: true, width: 150, cell: (r) => (<div><div className="text-ink-2">{r.event_time ? formatDateTime(r.event_time) : '—'}</div><div className="text-[11px] text-ink-3">{r.event_time ? formatRelativeTime(r.event_time) : ''}</div></div>) },
    { id: 'severity', header: '级别', sortable: true, width: 84, cell: (r) => { const s = (r.severity || 'unknown').toLowerCase(); return <Tag tone={SEVERITY_TONE[s] ?? 'neutral'}>{SEVERITY_LABEL[s] ?? s}</Tag>; } },
    {
      id: 'source', header: '来源 / 设备', width: 170,
      cell: (r) => (<div className="min-w-0"><div className="truncate text-ink-1">{r.source_name || (r.source_id != null ? `#${r.source_id}` : '—')}</div><div className="truncate text-[11px] text-ink-3">{[r.host, r.device, r.vendor].filter(Boolean).join(' · ') || '—'}</div></div>),
    },
    {
      id: 'network', header: '源 → 目的', width: 190,
      cell: (r) => {
        if (!r.src_ip && !r.dst_ip) return <span className="text-ink-3">—</span>;
        return <div className="font-mono text-[12px] text-ink-2"><div className="truncate">{r.src_ip || '—'}{r.src_port != null ? `:${r.src_port}` : ''}</div><div className="truncate text-ink-3">→ {r.dst_ip || '—'}{r.dst_port != null ? `:${r.dst_port}` : ''}</div></div>;
      },
    },
    {
      id: 'message', header: '日志内容',
      cell: (r) => (<div className="min-w-0 max-w-[460px]"><div className="truncate text-ink-1" title={r.message || ''}>{r.message || '—'}</div><div className="truncate text-[11px] text-ink-3">{[r.user_name ? `用户 ${r.user_name}` : '', r.action ? `动作 ${r.action}` : '', r.log_type ? LOG_TYPE_LABEL[r.log_type] ?? r.log_type : ''].filter(Boolean).join(' · ') || ' '}</div></div>),
    },
    { id: 'parse_status', header: '解析', width: 84, cell: (r) => <Tag tone={r.parse_status === 'parsed' ? 'ok' : r.parse_status === 'failed' ? 'cinnabar' : 'neutral'}>{PARSE_STATUS_LABEL[r.parse_status ?? ''] ?? r.parse_status ?? '—'}</Tag> },
  ], []);

  const detail = detailQuery.data as Record<string, any> | undefined;
  const fields = detail?.fields && typeof detail.fields === 'object' ? detail.fields : null;

  return (
    <div className="space-y-4">
      {entriesQuery.error ? <OpsErrorBanner error={entriesQuery.error} onRetry={() => void entriesQuery.refetch()} title="日志检索失败" /> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索日志内容 / 用户 / 动作 / IP…" className="w-64" />
            <Select aria-label="日志源筛选" className="w-40" value={sourceId != null ? String(sourceId) : ''} onChange={(e) => { onSourceChange(e.target.value ? Number(e.target.value) : null); setPage(1); }}>
              <option value="">全部日志源</option>
              {sourceOptions.map((s) => <option key={s.id} value={String(s.id)}>{s.name}</option>)}
            </Select>
            <Select aria-label="级别筛选" className="w-28" value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
              <option value="">全部级别</option>
              {Object.entries(SEVERITY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
            </Select>
            <Select aria-label="类型筛选" className="w-32" value={logType} onChange={(e) => { setLogType(e.target.value); setPage(1); }}>
              <option value="">全部类型</option>
              {LOG_TYPES.map((t) => <option key={t} value={t}>{LOG_TYPE_LABEL[t] ?? t}</option>)}
            </Select>
            <Select aria-label="解析状态筛选" className="w-28" value={parseStatus} onChange={(e) => { setParseStatus(e.target.value); setPage(1); }}>
              <option value="">全部状态</option>
              <option value="parsed">已解析</option><option value="failed">解析失败</option>
            </Select>
            <input aria-label="主机筛选" value={host} onChange={(e) => { setHost(e.target.value); setPage(1); }} placeholder="主机 / 设备名" className="h-8 w-36 rounded-md border border-line-2 bg-bg-1 px-2.5 text-[12px] text-ink-1 placeholder:text-ink-3 focus:border-accent-cyan focus:outline-none" />
            <label className="inline-flex cursor-pointer items-center gap-1.5 text-[12px] text-ink-2">
              <input type="checkbox" checked={timeOn} onChange={(e) => { setTimeOn(e.target.checked); setPage(1); }} className="accent-accent-cyan" />时间范围
            </label>
            {activeFilterCount > 0 ? <Button size="sm" variant="ghost" icon={<RotateCcw size={13} />} onClick={resetFilters}>重置筛选（{activeFilterCount}）</Button> : null}
            <div className="ml-auto flex items-center gap-2">
              <span className="text-caption text-ink-3">共 <span className="font-mono text-ink-2">{total}</span> 条</span>
              <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={entriesQuery.isFetching} onClick={() => void entriesQuery.refetch()}>刷新</Button>
              <Button size="sm" variant="secondary" icon={<Download size={13} />} loading={exporting === 'csv'} onClick={() => void handleExport('csv')}>导出 CSV</Button>
              <Button size="sm" variant="secondary" icon={<Download size={13} />} loading={exporting === 'json'} onClick={() => void handleExport('json')}>导出 JSON</Button>
            </div>
          </div>
          {timeOn ? (
            <div className="mt-2.5 flex flex-wrap items-center gap-2">
              <span className="text-caption text-ink-3">事件时间</span>
              <DateRangePicker start={range.start} end={range.end} onChange={(v) => { setRange(v); setPage(1); }} />
            </div>
          ) : null}
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          loading={entriesQuery.isLoading} error={entriesQuery.error ? errorMessage(entriesQuery.error, '加载失败') : null} onRetry={() => void entriesQuery.refetch()}
          emptyTitle={activeFilterCount > 0 ? '没有符合条件的日志' : '暂无已接入日志'}
          emptyDescription={activeFilterCount > 0 ? '尝试放宽筛选条件或调整时间范围。' : '启动日志源、推送日志或前往「导入」页签上传日志文件后即可在此检索。'}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={sort ? [{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }] : []}
          onSortingChange={(next) => { const first = next[0]; if (!first) { setSort('-event_time'); } else { setSort(`${first.desc ? '-' : ''}${first.id}`); } setPage(1); }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <Drawer
        open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }}
        title={detail ? `日志详情 #${detail.id}` : `日志详情 #${detailId ?? ''}`}
        description={detail ? `${formatDateTime(detail.event_time)} · ${detail.source_name || ''}` : undefined}
        size="xl"
        footer={<Button size="sm" variant="secondary" onClick={() => { setDetailId(null); if (detail?.source_id != null) { onSourceChange(Number(detail.source_id)); setPage(1); } }} disabled={!detail}>查看同源日志</Button>}
      >
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="日志详情加载失败" /> : null}
        {detailQuery.isLoading ? <div className="text-body text-ink-3">加载日志详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone={SEVERITY_TONE[(detail.severity || 'unknown').toLowerCase()] ?? 'neutral'}>{SEVERITY_LABEL[(detail.severity || 'unknown').toLowerCase()] ?? detail.severity}</Tag>
              {detail.parse_status ? <Tag tone={detail.parse_status === 'parsed' ? 'ok' : 'cinnabar'}>{PARSE_STATUS_LABEL[detail.parse_status] ?? detail.parse_status}</Tag> : null}
              {detail.format ? <Tag tone="outline">{String(detail.format).toUpperCase()}</Tag> : null}
              {detail.log_type ? <Tag tone="cyan">{LOG_TYPE_LABEL[detail.log_type] ?? detail.log_type}</Tag> : null}
              {detail.level_raw ? <Tag tone="neutral">原始级别 {detail.level_raw}</Tag> : null}
            </div>
            {detail.parse_error ? <Banner tone="warn">解析告警：{String(detail.parse_error)}</Banner> : null}
            <DescriptionList columns={2} items={[
              { label: '事件时间', value: formatDateTime(detail.event_time) },
              { label: '接收时间', value: formatDateTime(detail.received_at) },
              { label: '来源', value: detail.source_name || (detail.source_id != null ? `#${detail.source_id}` : '—') },
              { label: '日志类型', value: detail.log_type ? LOG_TYPE_LABEL[detail.log_type] ?? detail.log_type : '—' },
              { label: '主机', value: detail.host || '—' },
              { label: '设备 / 厂商 / 产品', value: [detail.device, detail.vendor, detail.product].filter(Boolean).join(' / ') || '—' },
              { label: '源地址', value: detail.src_ip ? `${detail.src_ip}${detail.src_port != null ? `:${detail.src_port}` : ''}` : '—', mono: true },
              { label: '目的地址', value: detail.dst_ip ? `${detail.dst_ip}${detail.dst_port != null ? `:${detail.dst_port}` : ''}` : '—', mono: true },
              { label: '用户', value: detail.user_name || '—', mono: true },
              { label: '动作', value: detail.action || '—', mono: true },
              { label: '日志摘要', value: detail.message || '—', span: 2 },
            ]} />
            <div>
              <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">原始日志</div>
              <CodeBlock code={String(detail.raw ?? detail.message ?? '')} language="text" copyable maxHeight={260} wrap />
            </div>
            {fields ? (
              <div>
                <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">解析字段</div>
                <CodeBlock code={JSON.stringify(fields, null, 2)} language="json" highlight="json" copyable maxHeight={300} />
              </div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
      <Dash />
    </div>
  );
}
