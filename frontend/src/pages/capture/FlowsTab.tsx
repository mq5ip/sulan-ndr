// 会话流：五元组会话检索、详情与 PCAP 切片
import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Activity, Download, ExternalLink, RefreshCw } from 'lucide-react';
import { Banner, Button, CodeBlock, DataTable, DescriptionList, Drawer, Select, Tag, type DataTableColumn } from '@/components/ui';
import type { TagTone } from '@/components/ui/Tag';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner } from '@/components/ops/common';
import { captureApi, type CaptureFlow } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatDuration, formatNumber, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { flowAppProtocolLabel, flowDirectionLabel, recentRangeIso } from './captureUtils';
import { useIsReleaseEdition } from '@/lib/edition';

const TIME_PRESETS = [
  { key: '1h', label: '近 1 小时', hours: 1 },
  { key: '6h', label: '近 6 小时', hours: 6 },
  { key: '24h', label: '近 24 小时', hours: 24 },
  { key: '7d', label: '近 7 天', hours: 24 * 7 },
  { key: '30d', label: '近 30 天', hours: 24 * 30 },
];

function riskTone(score: number | null | undefined): TagTone {
  const n = Number(score ?? 0);
  if (n >= 70) return 'cinnabar';
  if (n >= 40) return 'gold';
  if (n > 0) return 'cyan';
  return 'neutral';
}

export function FlowsTab({ onGoPcaps }: { onGoPcaps: () => void }) {
  const isReleaseEdition = useIsReleaseEdition();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const flowParam = searchParams.get('flow');
  const flowParamId = flowParam && /^[1-9]\d*$/.test(flowParam) ? Number(flowParam) : null;
  const [q, setQ] = useState('');
  const [protocol, setProtocol] = useState('');
  const [appProtocol, setAppProtocol] = useState('');
  const [direction, setDirection] = useState('');
  const [hasAlert, setHasAlert] = useState('');
  const [preset, setPreset] = useState('7d');
  const [range, setRange] = useState(() => recentRangeIso(24 * 7));
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-start_time');
  const [detailId, setDetailId] = useState<number | null>(flowParamId);
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    if (flowParamId !== null) setDetailId(flowParamId);
  }, [flowParamId]);

  const openDetail = (id: number | null) => {
    setDetailId(id);
    const next = new URLSearchParams(searchParams);
    if (id == null) next.delete('flow');
    else next.set('flow', String(id));
    setSearchParams(next, { replace: true });
  };

  const changePreset = (key: string) => {
    setPreset(key);
    const p = TIME_PRESETS.find((x) => x.key === key);
    if (p) setRange(recentRangeIso(p.hours));
    setPage(1);
  };
  const query = useMemo(() => ({
    page, page_size: pageSize, sort, start: range.start, end: range.end,
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(protocol ? { protocol } : {}),
    ...(appProtocol ? { app_protocol: appProtocol } : {}),
    ...(direction ? { direction } : {}),
    ...(hasAlert ? { has_alert: hasAlert } : {}),
  }), [page, pageSize, sort, range, q, protocol, appProtocol, direction, hasAlert]);
  const flowsQuery = useQuery({ queryKey: ['ops', 'capture', 'flows', query], queryFn: () => captureApi.flows(query), placeholderData: (prev) => prev, refetchInterval: 10_000 });
  const rows: CaptureFlow[] = Array.isArray(flowsQuery.data?.items) ? flowsQuery.data.items : [];
  const total = flowsQuery.data?.total ?? 0;
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'flow', detailId], queryFn: () => captureApi.flow(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;

  const downloadPcap = async (flow: { id: number | string }) => {
    setDownloading(true);
    try { const name = await captureApi.downloadFlowPcap(flow.id); toast.success(`已开始下载 ${name}`); }
    catch (e) { toast.error(errorMessage(e, '会话 PCAP 不可用或下载失败')); }
    finally { setDownloading(false); }
  };

  const columns = useMemo<DataTableColumn<CaptureFlow>[]>(() => [
    { id: 'start_time', header: '开始时间', sortable: true, width: 150, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.start_time)}</div><div className="text-[11px] text-ink-3">{r.start_time ? formatRelativeTime(r.start_time) : ''}</div></div>) },
    {
      id: 'endpoints', header: '源 → 目的', width: 250,
      cell: (r) => (
        <div className="font-mono text-[12px]">
          <div className="truncate text-ink-1">{r.src_ip || '—'}{r.src_port != null ? `:${r.src_port}` : ''}</div>
          <div className="truncate text-ink-3">→ {r.dst_ip || '—'}{r.dst_port != null ? `:${r.dst_port}` : ''}</div>
        </div>
      ),
    },
    { id: 'protocol', header: '协议 / 应用', width: 120, cell: (r) => (<div className="flex flex-wrap items-center gap-1"><Tag tone="outline">{r.protocol || '—'}</Tag>{r.app_protocol ? <Tag tone={r.app_protocol.toLowerCase() === 'unknown' ? 'neutral' : 'cyan'}>{flowAppProtocolLabel(r.app_protocol)}</Tag> : null}{r.direction ? <div className="w-full text-[11px] text-ink-3">{flowDirectionLabel(r.direction)}</div> : null}</div>) },
    { id: 'bytes_total', header: '包 / 字节', sortable: true, width: 140, cell: (r) => (<div className="text-[12px]"><div className="font-mono text-ink-2">{formatBytes(r.bytes_total ?? 0)}</div><div className="text-[11px] text-ink-3">{formatNumber(r.packets_total ?? 0)} 包{r.duration_ms != null ? ` · ${formatDuration(r.duration_ms)}` : ''}</div></div>) },
    { id: 'risk_score', header: '风险 / 告警', sortable: true, width: 130, cell: (r) => (<div className="flex items-center gap-1.5">{Number(r.alert_count ?? 0) > 0 ? <Tag tone="cinnabar">告警 {r.alert_count}</Tag> : <Tag tone={riskTone(r.risk_score)}>风险 {Number(r.risk_score ?? 0)}</Tag>}{Number(r.alert_count ?? 0) > 0 && r.risk_score != null ? <span className="text-[11px] text-ink-3">风险 {Number(r.risk_score)}</span> : null}</div>) },
    { id: 'alert_count', header: '关联', width: 130, cell: (r) => (<div className="text-[11px] text-ink-3">{r.src_asset_id != null ? `源资产 #${r.src_asset_id}` : '源未识别'}{r.dst_asset_id != null ? ` · 目的资产 #${r.dst_asset_id}` : ''}</div>) },
  ], []);

  const filterCount = [q.trim(), protocol, appProtocol, direction, hasAlert].filter(Boolean).length + (preset !== '7d' ? 1 : 0);
  return (
    <div className="space-y-4" data-testid="capture-flows-tab">
      {flowsQuery.error ? <OpsErrorBanner error={flowsQuery.error} onRetry={() => void flowsQuery.refetch()} title="会话流加载失败" /> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索 IP / flow_key / HTTP / 元数据…" className="w-64" />
            <Select aria-label="时间窗筛选" className="w-32" value={preset} onChange={(e) => changePreset(e.target.value)}>{TIME_PRESETS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}</Select>
            <Select aria-label="传输层协议筛选" className="w-28" value={protocol} onChange={(e) => { setProtocol(e.target.value); setPage(1); }}><option value="">全部协议</option><option value="TCP">TCP</option><option value="UDP">UDP</option><option value="ICMP">ICMP</option><option value="OTHER">其他</option></Select>
            <Select aria-label="应用协议筛选" className="w-32" value={appProtocol} onChange={(e) => { setAppProtocol(e.target.value); setPage(1); }}><option value="">全部应用</option><option value="http">HTTP</option><option value="https">HTTPS</option><option value="dns">DNS</option><option value="tls">TLS</option><option value="ssh">SSH</option><option value="smtp">SMTP</option><option value="ftp">FTP</option><option value="unknown">未知</option></Select>
            <Select aria-label="方向筛选" className="w-28" value={direction} onChange={(e) => { setDirection(e.target.value); setPage(1); }}><option value="">全部方向</option><option value="outbound">出站</option><option value="inbound">入站</option><option value="internal">内网</option><option value="external">外部</option></Select>
            <Select aria-label="关联告警筛选" className="w-28" value={hasAlert} onChange={(e) => { setHasAlert(e.target.value); setPage(1); }}><option value="">告警不限</option><option value="true">有关联告警</option><option value="false">无告警</option></Select>
            <span className="text-caption text-ink-3">共 {total} 条会话</span>
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={flowsQuery.isFetching} onClick={() => void flowsQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setProtocol(''); setAppProtocol(''); setDirection(''); setHasAlert(''); setPreset('7d'); setRange(recentRangeIso(24 * 7)); setPage(1); }}>重置筛选</Button> : null}
              <Button size="sm" variant="secondary" onClick={onGoPcaps}>PCAP 库</Button>
            </div>
          </div>
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          loading={flowsQuery.isLoading} error={flowsQuery.error ? errorMessage(flowsQuery.error, '加载失败') : null} onRetry={() => void flowsQuery.refetch()}
          emptyTitle={filterCount > 0 ? '没有符合条件的会话流' : '时间窗内暂无会话流'}
          emptyDescription={filterCount > 0 ? '尝试放宽筛选条件或扩大时间窗。' : (isReleaseEdition ? '启动实时采集或回放 PCAP，或前往「采集任务」创建采集任务以生成会话。' : '启动实时采集、回放 PCAP，或在「采集任务」创建演示采集任务以生成会话。')}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={[{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }]}
          onSortingChange={(next) => { const first = next[0]; setSort(first ? `${first.desc ? '-' : ''}${first.id}` : '-start_time'); setPage(1); }}
          onRowClick={(r) => openDetail(r.id)}
        />
      </SectionCard>

      <Drawer open={detailId !== null} onOpenChange={(o) => { if (!o) openDetail(null); }} title={detail ? `会话流 #${detail.id}` : `会话流 #${detailId ?? ''}`} description={detail ? `${detail.flow_key || ''}` : undefined} size="xl"
        footer={detail ? (<div className="flex flex-wrap gap-2"><Button size="sm" variant="secondary" icon={<Download size={13} />} loading={downloading} onClick={() => void downloadPcap(detail)}>下载会话 PCAP</Button><Button size="sm" variant="secondary" icon={<ExternalLink size={13} />} onClick={() => navigate(`/search?q=${encodeURIComponent(`ip:${detail.src_ip || detail.dst_ip || ''}`)}`)}>全流量回溯检索</Button></div>) : undefined}>
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="会话详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载会话详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone="outline">{detail.protocol || '—'}</Tag>{detail.app_protocol ? <Tag tone={detail.app_protocol.toLowerCase() === 'unknown' ? 'neutral' : 'cyan'}>{flowAppProtocolLabel(detail.app_protocol)}</Tag> : null}{detail.direction ? <Tag tone="neutral">{flowDirectionLabel(detail.direction)}</Tag> : null}
              {Number(detail.alert_count ?? 0) > 0 ? <Tag tone="cinnabar">关联告警 {detail.alert_count}</Tag> : null}
              <Tag tone={riskTone(detail.risk_score)}>风险评分 {Number(detail.risk_score ?? 0)}</Tag>
            </div>
            <DescriptionList columns={2} items={[
              { label: 'flow_key', value: detail.flow_key || '—', mono: true, span: 2 },
              { label: '源地址', value: `${detail.src_ip || '—'}${detail.src_port != null ? `:${detail.src_port}` : ''}`, mono: true },
              { label: '目的地址', value: `${detail.dst_ip || '—'}${detail.dst_port != null ? `:${detail.dst_port}` : ''}`, mono: true },
              { label: '源 MAC', value: detail.src_mac || '—', mono: true },
              { label: '目的 MAC', value: detail.dst_mac || '—', mono: true },
              { label: '开始时间', value: formatDateTime(detail.start_time) },
              { label: '结束时间', value: formatDateTime(detail.end_time) },
              { label: '持续时长', value: formatDuration(detail.duration_ms) },
              { label: 'TCP 状态', value: detail.tcp_state || '—', mono: true },
              { label: '正向包 / 字节', value: `${formatNumber(detail.packets_fwd ?? 0)} / ${formatBytes(detail.bytes_fwd ?? 0)}` },
              { label: '反向包 / 字节', value: `${formatNumber(detail.packets_rev ?? 0)} / ${formatBytes(detail.bytes_rev ?? 0)}` },
              { label: '总包数 / 总字节', value: `${formatNumber(detail.packets_total ?? 0)} / ${formatBytes(detail.bytes_total ?? 0)}` },
              { label: '关联告警数', value: String(detail.alert_count ?? 0) },
              { label: '源 / 目的资产', value: `${detail.src_asset_id != null ? `#${detail.src_asset_id}` : '—'} / ${detail.dst_asset_id != null ? `#${detail.dst_asset_id}` : '—'}` },
              { label: '源 / 目的国家', value: `${detail.src_country || '—'} / ${detail.dst_country || '—'}` },
              { label: '采集任务', value: detail.capture_task_id != null ? `#${detail.capture_task_id}` : '—' },
              { label: '探针', value: detail.probe_id != null ? `#${detail.probe_id}` : '—' },
              { label: 'PCAP 文件', value: detail.pcap_file_id != null ? `#${detail.pcap_file_id}` : '—' },
              { label: '入库时间', value: formatDateTime(detail.created_at) },
            ]} />
            {detail.http ? (<div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">HTTP 解析</div><CodeBlock code={JSON.stringify(detail.http, null, 2)} language="json" highlight="json" copyable maxHeight={280} /></div>) : null}
            {detail.metadata ? (<div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">协议元数据</div><CodeBlock code={JSON.stringify(detail.metadata, null, 2)} language="json" highlight="json" copyable maxHeight={280} /></div>) : null}
            {!detail.http && !detail.metadata ? <Banner tone="info">该会话没有附加的 HTTP 解析或协议元数据。</Banner> : null}
          </div>
        ) : null}
      </Drawer>
      <Dash />
    </div>
  );
}
