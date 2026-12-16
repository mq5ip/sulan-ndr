// DNS 解析记录：查询检索、威胁标记与详情
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Globe2, RefreshCw } from 'lucide-react';
import { Banner, Button, CodeBlock, DataTable, DescriptionList, Drawer, Select, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner, TagList } from '@/components/ops/common';
import { captureApi, type CaptureDnsRecord } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatNumber, formatRelativeTime } from '@/lib/format';
import { PROTOCOL_FLAG_LABEL, recentRangeIso } from './captureUtils';
import type { TagTone } from '@/components/ui/Tag';

const DNS_TIME_PRESETS = [
  { key: 'all', label: '全部时间', hours: 0 },
  { key: '24h', label: '近 24 小时', hours: 24 },
  { key: '7d', label: '近 7 天', hours: 24 * 7 },
  { key: '30d', label: '近 30 天', hours: 24 * 30 },
];
const DNS_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'PTR', 'SRV', 'SOA', 'HTTPS', 'ANY'];
const RCODES = ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'REFUSED', 'FORMERR', 'NOTIMP', 'OTHER'];
const RCODE_TONE: Record<string, TagTone> = { NOERROR: 'ok', NXDOMAIN: 'gold', SERVFAIL: 'cinnabar', REFUSED: 'cinnabar' };

export function DnsTab() {
  const [q, setQ] = useState('');
  const [queryType, setQueryType] = useState('');
  const [rcode, setRcode] = useState('');
  const [threat, setThreat] = useState('');
  const [preset, setPreset] = useState('all');
  const [range, setRange] = useState<{ start?: string; end?: string }>({});
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-query_time');
  const [detailId, setDetailId] = useState<number | null>(null);

  const changePreset = (key: string) => {
    setPreset(key); const p = DNS_TIME_PRESETS.find((x) => x.key === key);
    if (p && p.hours > 0) setRange(recentRangeIso(p.hours)); else setRange({});
    setPage(1);
  };
  const query = useMemo(() => ({
    page, page_size: pageSize, sort, ...range,
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(queryType ? { query_type: queryType } : {}),
    ...(rcode ? { response_code: rcode } : {}),
    ...(threat ? { threat } : {}),
  }), [page, pageSize, sort, range, q, queryType, rcode, threat]);
  const dnsQuery = useQuery({ queryKey: ['ops', 'capture', 'dns', query], queryFn: () => captureApi.dns(query), placeholderData: (prev) => prev });
  const rows: CaptureDnsRecord[] = Array.isArray(dnsQuery.data?.items) ? dnsQuery.data.items : [];
  const total = dnsQuery.data?.total ?? 0;
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'dns-record', detailId], queryFn: () => captureApi.dnsRecord(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;

  const columns = useMemo<DataTableColumn<CaptureDnsRecord>[]>(() => [
    { id: 'query_time', header: '查询时间', sortable: true, width: 150, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.query_time)}</div><div className="text-[11px] text-ink-3">{r.query_time ? formatRelativeTime(r.query_time) : ''}</div></div>) },
    { id: 'query_name', header: '查询域名', width: 250, cell: (r) => (<div className="min-w-0"><div className="flex items-center gap-1.5"><Globe2 size={13} className="shrink-0 text-cyan-500" /><span className="truncate font-mono text-[12px] text-ink-1" title={r.query_name || ''}>{r.query_name || '—'}</span></div><div className="truncate text-[11px] text-ink-3">{r.src_ip || '—'}{r.src_port != null ? `:${r.src_port}` : ''} → {r.dst_ip || '—'}</div></div>) },
    { id: 'query_type', header: '类型', width: 76, cell: (r) => <Tag tone="outline">{r.query_type || '—'}</Tag> },
    { id: 'response_code', header: '响应码', width: 100, cell: (r) => <Tag tone={RCODE_TONE[r.response_code ?? ''] ?? 'neutral'}>{r.response_code || '—'}</Tag> },
    { id: 'answers', header: '应答 / TTL', width: 210, cell: (r) => {
      const ans = Array.isArray(r.answers) ? r.answers : r.answers ? [r.answers] : [];
      const list = ans.map((a) => (typeof a === 'string' ? a : (a && typeof a === 'object' && 'data' in a ? String((a as { data?: unknown }).data ?? '') : JSON.stringify(a))));
      return (<div className="min-w-0"><TagList values={list} max={2} /><div className="mt-0.5 text-[11px] text-ink-3">{r.ttl != null ? `TTL ${r.ttl}s` : 'TTL —'}{r.latency_ms != null ? ` · ${formatNumber(r.latency_ms, 1)} ms` : ''}</div></div>);
    } },
    { id: 'threat', header: '威胁标记', width: 170, cell: (r) => {
      const flags = Array.isArray(r.threat_flags) ? r.threat_flags : [];
      if (flags.length === 0) return <span className="text-[11px] text-ink-3">无</span>;
      return <div className="flex flex-wrap gap-1">{flags.map((f) => <Tag key={f} tone="cinnabar">{PROTOCOL_FLAG_LABEL[f] ?? f}</Tag>)}</div>;
    } },
  ], []);

  const filterCount = [q.trim(), queryType, rcode, threat].filter(Boolean).length + (preset !== 'all' ? 1 : 0);
  const answersText = detail ? JSON.stringify(detail.answers ?? null, null, 2) : '';
  return (
    <div className="space-y-4" data-testid="capture-dns-tab">
      {dnsQuery.error ? <OpsErrorBanner error={dnsQuery.error} onRetry={() => void dnsQuery.refetch()} title="DNS 记录加载失败" /> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索域名 / 源 IP / 目的 IP…" className="w-64" />
            <Select aria-label="DNS 时间窗" className="w-32" value={preset} onChange={(e) => changePreset(e.target.value)}>{DNS_TIME_PRESETS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}</Select>
            <Select aria-label="记录类型筛选" className="w-28" value={queryType} onChange={(e) => { setQueryType(e.target.value); setPage(1); }}><option value="">全部类型</option>{DNS_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}</Select>
            <Select aria-label="响应码筛选" className="w-32" value={rcode} onChange={(e) => { setRcode(e.target.value); setPage(1); }}><option value="">全部响应码</option>{RCODES.map((c) => <option key={c} value={c}>{c}</option>)}</Select>
            <Select aria-label="威胁标记筛选" className="w-28" value={threat} onChange={(e) => { setThreat(e.target.value); setPage(1); }}><option value="">威胁不限</option><option value="true">仅威胁标记</option><option value="false">无威胁</option></Select>
            <span className="text-caption text-ink-3">共 {total} 条记录</span>
            <div className="ml-auto flex items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={dnsQuery.isFetching} onClick={() => void dnsQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setQueryType(''); setRcode(''); setThreat(''); setPreset('all'); setRange({}); setPage(1); }}>重置筛选</Button> : null}
            </div>
          </div>
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          loading={dnsQuery.isLoading} error={dnsQuery.error ? errorMessage(dnsQuery.error, '加载失败') : null} onRetry={() => void dnsQuery.refetch()}
          emptyTitle={filterCount > 0 ? '没有符合条件的 DNS 记录' : '暂无 DNS 解析记录'}
          emptyDescription={filterCount > 0 ? '尝试放宽筛选条件或调整时间窗。' : '采集到 DNS 流量后，查询记录会在此展示并标注可疑解析行为。'}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={[{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }]}
          onSortingChange={(next) => { const first = next[0]; setSort(first ? `${first.desc ? '-' : ''}${first.id}` : '-query_time'); setPage(1); }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <Drawer open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }} title={detail ? `DNS 记录 #${detail.id}` : `DNS 记录 #${detailId ?? ''}`} description={detail?.query_name || undefined} size="lg">
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="DNS 详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载 DNS 详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone="outline">{detail.query_type || '—'}</Tag><Tag tone={RCODE_TONE[detail.response_code ?? ''] ?? 'neutral'}>{detail.response_code || '—'}</Tag>
              {(Array.isArray(detail.threat_flags) ? detail.threat_flags : []).map((f) => <Tag key={f} tone="cinnabar">{PROTOCOL_FLAG_LABEL[f] ?? f}</Tag>)}
            </div>
            <DescriptionList columns={2} items={[
              { label: '查询域名', value: detail.query_name || '—', mono: true, span: 2 },
              { label: '查询时间', value: formatDateTime(detail.query_time) },
              { label: '入库时间', value: formatDateTime(detail.created_at) },
              { label: '源地址', value: `${detail.src_ip || '—'}${detail.src_port != null ? `:${detail.src_port}` : ''}`, mono: true },
              { label: '目的地址', value: `${detail.dst_ip || '—'}${detail.dst_port != null ? `:${detail.dst_port}` : ''}`, mono: true },
              { label: '事务 ID', value: detail.transaction_id != null ? `0x${Number(detail.transaction_id).toString(16)}` : '—', mono: true },
              { label: '查询类', value: String((detail as Record<string, unknown>).query_class ?? '—'), mono: true },
              { label: 'TTL', value: detail.ttl != null ? `${detail.ttl} 秒` : '—' },
              { label: '响应大小', value: (detail as Record<string, unknown>).response_size != null ? `${formatNumber(Number((detail as Record<string, unknown>).response_size))} 字节` : '—' },
              { label: '解析时延', value: detail.latency_ms != null ? `${formatNumber(detail.latency_ms, 1)} ms` : '—' },
              { label: '关联会话', value: detail.flow_id != null ? `#${detail.flow_id}` : '—' },
              { label: '探针', value: detail.probe_id != null ? `#${detail.probe_id}` : '—' },
              { label: '关联资产', value: detail.asset_id != null ? `#${detail.asset_id}` : '—' },
            ]} />
            <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">应答内容</div><CodeBlock code={answersText || '[]'} language="json" highlight="json" copyable maxHeight={220} /></div>
            <Banner tone="info">DNS 载荷仅作为解析结果展示，不执行其中内容；可疑标记来自后端规则引擎。</Banner>
          </div>
        ) : null}
      </Drawer>
      <Dash />
    </div>
  );
}
