// 还原文件：HTTP/FTP/SMTP 还原样本、判定与隔离区下载
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Download, FileText, RefreshCw } from 'lucide-react';
import { Banner, Button, CodeBlock, DataTable, DescriptionList, Drawer, Select, Tag, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { captureApi } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import type { RecoveredFileItem } from '@/types/ops';
import { formatBytes, formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { AV_VERDICT_LABEL, AV_VERDICT_TONE, recentRangeIso, shortSha } from './captureUtils';
import { useUrlParam } from '@/hooks/useUrlParam';

const FILE_TIME_PRESETS = [
  { key: 'all', label: '全部时间', hours: 0 },
  { key: '24h', label: '近 24 小时', hours: 24 },
  { key: '7d', label: '近 7 天', hours: 24 * 7 },
  { key: '30d', label: '近 30 天', hours: 24 * 30 },
];
const FILE_TYPES = ['pe', 'elf', 'pdf', 'office', 'script', 'archive', 'image', 'text', 'binary', 'other'];
const FILE_TYPE_LABEL: Record<string, string> = { pe: 'PE', elf: 'ELF', pdf: 'PDF', office: 'Office', script: '脚本', archive: '压缩包', image: '图片', text: '文本', binary: '二进制', other: '其他' };
const PROTOCOLS = ['http', 'ftp', 'smtp', 'imap', 'pop3', 'smb', 'dns', 'other'];
const AV_VERDICT_VALUES = new Set(Object.keys(AV_VERDICT_LABEL));

export function FilesTab() {
  const { canWrite } = useOpsRole();
  const [q, setQ] = useState('');
  const [verdictRaw, setVerdictRaw] = useUrlParam('av_verdict');
  const verdict = AV_VERDICT_VALUES.has(verdictRaw) ? verdictRaw : '';
  // 兼容从其它控制台页面通过 `av_verdict=unscanned` 跳转查看未扫描文件。
  const [fileType, setFileType] = useState('');
  const [protocol, setProtocol] = useState('');
  const [quarantined, setQuarantined] = useState('');
  const [preset, setPreset] = useState('all');
  const [range, setRange] = useState<{ start?: string; end?: string }>({});
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-first_seen');
  const [detailId, setDetailId] = useState<number | null>(null);
  const [downloadingId, setDownloadingId] = useState<number | null>(null);

  const setVerdict = (next: string) => { setVerdictRaw(AV_VERDICT_VALUES.has(next) ? next : ''); setPage(1); };

  const changePreset = (key: string) => {
    setPreset(key); const p = FILE_TIME_PRESETS.find((x) => x.key === key);
    if (p && p.hours > 0) setRange(recentRangeIso(p.hours)); else setRange({});
    setPage(1);
  };
  const query = useMemo(() => ({
    page, page_size: pageSize, sort, ...range,
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(verdict ? { av_verdict: verdict } : {}),
    ...(fileType ? { file_type: fileType } : {}),
    ...(protocol ? { source_protocol: protocol } : {}),
    ...(quarantined ? { quarantined } : {}),
  }), [page, pageSize, sort, range, q, verdict, fileType, protocol, quarantined]);
  const filesQuery = useQuery({ queryKey: ['ops', 'capture', 'files', query], queryFn: () => captureApi.files(query), placeholderData: (prev) => prev });
  const rows: RecoveredFileItem[] = Array.isArray(filesQuery.data?.items) ? filesQuery.data.items : [];
  const total = filesQuery.data?.total ?? 0;
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'file', detailId], queryFn: () => captureApi.file(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;

  const downloadSample = async (f: RecoveredFileItem) => {
    setDownloadingId(f.id);
    try { const name = await captureApi.downloadFileSample(f.id, f.filename || `file-${f.id}.bin`); toast.success(`已开始下载隔离区样本 ${name}`); }
    catch (e) { toast.error(errorMessage(e, '样本内容不存在或已被清理，无法下载')); }
    finally { setDownloadingId(null); }
  };

  const columns = useMemo<DataTableColumn<RecoveredFileItem>[]>(() => [
    {
      id: 'filename', header: '文件', width: 250,
      cell: (r) => (
        <div className="min-w-0"><div className="flex items-center gap-1.5"><FileText size={14} className="shrink-0 text-cyan-500" /><span className="truncate font-medium text-ink-1" title={r.filename || ''}>{r.filename || '（未命名）'}</span></div><div className="truncate text-[11px] text-ink-3">#{r.id} · {r.source_protocol || '未知协议'} {r.direction || ''} · {r.mime_type || 'application/octet-stream'}</div></div>
      ),
    },
    { id: 'size', header: '大小', width: 90, cell: (r) => <span className="font-mono text-[12px] text-ink-2">{formatBytes(r.size_bytes ?? 0)}</span> },
    { id: 'file_type', header: '类型', width: 80, cell: (r) => <Tag tone="outline">{FILE_TYPE_LABEL[r.file_type ?? ''] ?? r.file_type ?? '—'}</Tag> },
    { id: 'av_verdict', header: 'AV 判定', width: 150, cell: (r) => (<div className="space-y-1"><div><Tag tone={AV_VERDICT_TONE[r.av_verdict ?? ''] ?? 'neutral'}>{AV_VERDICT_LABEL[r.av_verdict ?? ''] ?? r.av_verdict ?? '未扫描'}</Tag></div>{r.malware_family ? <div className="truncate text-[11px] text-cinnabar" title={r.malware_family}>{r.malware_family}</div> : r.av_signature ? <div className="truncate text-[11px] text-ink-3" title={r.av_signature}>{r.av_signature}</div> : null}</div>) },
    { id: 'hash', header: 'SHA-256', width: 150, cell: (r) => <span className="font-mono text-[11px] text-ink-2" title={r.sha256 || ''}>{shortSha(r.sha256, 16)}</span> },
    { id: 'source', header: '来源', width: 170, cell: (r) => (<div className="min-w-0"><div className="truncate font-mono text-[11px] text-ink-2" title={r.source_url || ''}>{r.source_url || `${r.source_ip || '—'} → ${r.dest_ip || '—'}`}</div><div className="flex items-center gap-1 text-[11px] text-ink-3">{r.quarantined ? <Tag tone="gold">已隔离</Tag> : null}<span>{formatRelativeTime(r.first_seen ?? r.created_at)}</span></div></div>) },
    {
      id: 'actions', header: '操作', width: 100,
      cell: (r) => (
        <div onClick={(e) => e.stopPropagation()}>
          <RoleButton size="sm" variant="ghost" icon={<Download size={13} />} loading={downloadingId === r.id} onClick={() => void downloadSample(r)} disabledTip="当前角色无权下载隔离区样本，需要分析员（analyst）及以上权限">下载</RoleButton>
        </div>
      ),
    },
  ], [downloadingId]);

  const filterCount = [q.trim(), verdict, fileType, protocol, quarantined].filter(Boolean).length + (preset !== 'all' ? 1 : 0);
  return (
    <div className="space-y-4" data-testid="capture-files-tab">
      {filesQuery.error ? <OpsErrorBanner error={filesQuery.error} onRetry={() => void filesQuery.refetch()} title="还原文件加载失败" /> : null}
      {!canWrite ? <Banner tone="readonly">当前角色为只读模式：可浏览还原文件与哈希判定；下载隔离区样本需要分析员（analyst）及以上权限，下载行为会写入审计日志。</Banner> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索文件名 / SHA-256 / MD5 / URL…" className="w-64" />
            <Select aria-label="文件时间窗" className="w-32" value={preset} onChange={(e) => changePreset(e.target.value)}>{FILE_TIME_PRESETS.map((p) => <option key={p.key} value={p.key}>{p.label}</option>)}</Select>
            <Select aria-label="AV 判定筛选" className="w-28" value={verdict} onChange={(e) => setVerdict(e.target.value)}><option value="">全部判定</option>{Object.entries(AV_VERDICT_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</Select>
            <Select aria-label="文件类型筛选" className="w-28" value={fileType} onChange={(e) => { setFileType(e.target.value); setPage(1); }}><option value="">全部类型</option>{FILE_TYPES.map((t) => <option key={t} value={t}>{FILE_TYPE_LABEL[t] ?? t}</option>)}</Select>
            <Select aria-label="来源协议筛选" className="w-28" value={protocol} onChange={(e) => { setProtocol(e.target.value); setPage(1); }}><option value="">全部协议</option>{PROTOCOLS.map((p) => <option key={p} value={p}>{p.toUpperCase()}</option>)}</Select>
            <Select aria-label="隔离状态筛选" className="w-28" value={quarantined} onChange={(e) => { setQuarantined(e.target.value); setPage(1); }}><option value="">隔离不限</option><option value="true">已隔离</option><option value="false">未隔离</option></Select>
            <span className="text-caption text-ink-3">共 {total} 个文件</span>
            <div className="ml-auto flex items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={filesQuery.isFetching} onClick={() => void filesQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setVerdictRaw(''); setFileType(''); setProtocol(''); setQuarantined(''); setPreset('all'); setRange({}); setPage(1); }}>重置筛选</Button> : null}
            </div>
          </div>
        </div>
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          loading={filesQuery.isLoading} error={filesQuery.error ? errorMessage(filesQuery.error, '加载失败') : null} onRetry={() => void filesQuery.refetch()}
          emptyTitle={filterCount > 0 ? '没有符合条件的还原文件' : '暂无还原文件'}
          emptyDescription={filterCount > 0 ? '尝试放宽筛选条件或调整时间窗。' : '当 HTTP/FTP/SMTP 等明文流量携带文件载荷时，文件会被还原并在此展示；哈希与静态判定不执行样本。'}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={[{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }]}
          onSortingChange={(next) => { const first = next[0]; setSort(first ? `${first.desc ? '-' : ''}${first.id}` : '-first_seen'); setPage(1); }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <Drawer open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }} title={detail ? `还原文件 #${detail.id}` : `还原文件 #${detailId ?? ''}`} description={detail?.filename || undefined} size="lg"
        footer={detail ? (<div className="flex flex-wrap gap-2"><RoleButton size="sm" variant="secondary" icon={<Download size={13} />} loading={downloadingId === detail.id} onClick={() => void downloadSample(detail)} disabledTip="需要分析员（analyst）及以上权限">下载隔离区样本</RoleButton></div>) : undefined}>
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="还原文件详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载还原文件详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone={AV_VERDICT_TONE[detail.av_verdict ?? ''] ?? 'neutral'}>{AV_VERDICT_LABEL[detail.av_verdict ?? ''] ?? detail.av_verdict ?? '未扫描'}</Tag>
              {detail.quarantined ? <Tag tone="gold">已隔离</Tag> : null}{detail.file_type ? <Tag tone="outline">{FILE_TYPE_LABEL[detail.file_type] ?? detail.file_type}</Tag> : null}{detail.source_protocol ? <Tag tone="cyan">{detail.source_protocol.toUpperCase()}</Tag> : null}
              {detail.malware_family ? <Tag tone="cinnabar">{detail.malware_family}</Tag> : null}
            </div>
            <DescriptionList columns={2} items={[
              { label: '文件名', value: detail.filename || '—', mono: true, span: 2 },
              { label: '大小', value: formatBytes(detail.size_bytes ?? 0) },
              { label: 'MIME 类型', value: detail.mime_type || '—', mono: true },
              { label: '扩展名', value: detail.extension || '—', mono: true },
              { label: '方向', value: detail.direction || '—' },
              { label: 'SHA-256', value: detail.sha256 || '—', mono: true, span: 2 },
              { label: 'MD5', value: detail.md5 || '—', mono: true },
              { label: 'SHA-1', value: detail.sha1 || '—', mono: true },
              { label: '来源 URL', value: detail.source_url || '—', mono: true, span: 2 },
              { label: '源 / 目的 IP', value: `${detail.source_ip || '—'} → ${detail.dest_ip || '—'}`, mono: true, span: 2 },
              { label: 'AV 签名', value: detail.av_signature || '—', span: 2 },
              { label: '恶意家族', value: detail.malware_family || '—' },
              { label: '首次发现', value: formatDateTime(detail.first_seen) },
              { label: '关联会话', value: detail.flow_id != null ? `#${detail.flow_id}` : '—' },
              { label: '探针', value: detail.probe_id != null ? `#${detail.probe_id}` : '—' },
            ]} />
            <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">原始记录</div><CodeBlock code={JSON.stringify(detail, null, 2)} language="json" highlight="json" copyable maxHeight={280} /></div>
            <Banner tone="info">沙箱与 AV 仅执行静态/模拟分析，不执行样本；隔离区样本下载需要分析员及以上权限并写入审计日志。</Banner>
          </div>
        ) : null}
      </Drawer>
      <Dash />
    </div>
  );
}
