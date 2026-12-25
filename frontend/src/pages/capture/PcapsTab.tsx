// PCAP 库：上传、下载、详情与回放
import { useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, FileArchive, PlayCircle, Plus, RefreshCw, Trash2, Upload } from 'lucide-react';
import {
  Banner, Button, CodeBlock, ConfirmDialog, DataTable, DescriptionList, Drawer, Input, Modal, Select, Tag,
  type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, Dash, OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { captureApi, type PcapFile } from '@/api/ops/capture';
import { errorMessage } from '@/api/client';
import { formatBytes, formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { shortSha } from './captureUtils';
import { useIsReleaseEdition } from '@/lib/edition';

const PCAP_SOURCE_LABEL: Record<string, string> = {
  live: '实时抓包', replay: '回放/演示', upload: '手动上传', manual: '手动上传', import: '离线导入', demo: '演示种子', flow: '会话切片', task: '抓包任务',
};

export function PcapsTab({ onGoTasks }: { onGoTasks: () => void }) {
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const { canWrite } = useOpsRole();
  const [q, setQ] = useState('');
  const [source, setSource] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sort, setSort] = useState('-created_at');
  const [detailId, setDetailId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<PcapFile | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => captureApi.batchDeletePcaps(ids),
    onDeleted: () => {
      if (deleteTarget) setDeleteTarget(null);
      if (detailId !== null && batch.selected.has(String(detailId))) setDetailId(null);
      refresh();
    },
    entityLabel: 'PCAP 文件',
  });
  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadDesc, setUploadDesc] = useState('');
  const [uploadIface, setUploadIface] = useState('');
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const [replayTarget, setReplayTarget] = useState<PcapFile | null>(null);
  const [replaySpeed, setReplaySpeed] = useState('1');
  const [replayError, setReplayError] = useState<string | null>(null);
  const [replaying, setReplaying] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const query = useMemo(() => ({
    page, page_size: pageSize, sort,
    ...(q.trim() ? { q: q.trim() } : {}),
    ...(source ? { source } : {}),
  }), [page, pageSize, sort, q, source]);
  const pcapsQuery = useQuery({
    queryKey: ['ops', 'capture', 'pcaps', query],
    queryFn: () => captureApi.pcaps(query),
    placeholderData: (prev) => prev,
  });
  const rows: PcapFile[] = Array.isArray(pcapsQuery.data?.items) ? pcapsQuery.data.items : [];
  const total = pcapsQuery.data?.total ?? 0;
  const detailQuery = useQuery({ queryKey: ['ops', 'capture', 'pcap', detailId], queryFn: () => captureApi.pcap(detailId as number), enabled: detailId !== null });
  const detail = detailQuery.data;
  const refresh = () => void qc.invalidateQueries({ queryKey: ['ops', 'capture'] });

  const openUpload = () => { setUploadFile(null); setUploadDesc(''); setUploadIface(''); setUploadError(null); setUploadOpen(true); };
  const submitUpload = async () => {
    if (!uploadFile) { setUploadError('请选择 .pcap 或 .pcapng 文件'); return; }
    setUploading(true); setUploadError(null);
    try {
      const pcap = await captureApi.uploadPcap(uploadFile, { description: uploadDesc.trim() || undefined, interface: uploadIface.trim() || undefined });
      if (pcap.duplicate) toast.info(`文件已存在（SHA-256 相同），复用已有 PCAP #${pcap.id}`);
      else toast.success(`PCAP「${pcap.filename}」已上传（#${pcap.id}）`);
      setUploadOpen(false); setPage(1); refresh();
    } catch (e) { setUploadError(errorMessage(e, '上传 PCAP 失败')); } finally { setUploading(false); }
  };

  const handleDownload = async (p: PcapFile) => {
    setBusyId(`dl:${p.id}`);
    try { const name = await captureApi.downloadPcapFile(p.id, p.filename); toast.success(`已开始下载 ${name}`); }
    catch (e) { toast.error(errorMessage(e, '下载 PCAP 失败')); }
    finally { setBusyId(null); }
  };

  const submitDelete = async () => {
    if (!deleteTarget) return;
    setBusyId(`del:${deleteTarget.id}`);
    try {
      await captureApi.deletePcap(deleteTarget.id);
      toast.success(`PCAP「${deleteTarget.filename}」已删除`);
      setDeleteTarget(null);
      if (detailId === deleteTarget.id) setDetailId(null);
      refresh();
    } catch (e) { toast.error(errorMessage(e, '删除 PCAP 失败')); } finally { setBusyId(null); }
  };

  const openReplay = (p: PcapFile) => { setReplayTarget(p); setReplaySpeed('1'); setReplayError(null); };
  const submitReplay = async () => {
    if (!replayTarget) return;
    const speed = Number(replaySpeed);
    if (!Number.isFinite(speed) || speed <= 0) { setReplayError('倍速需为大于 0 的数字'); return; }
    setReplaying(true); setReplayError(null);
    try {
      const task = await captureApi.replay({ pcap_file_id: replayTarget.id, speed });
      toast.success(`回放任务「${task.name}」已创建`);
      setReplayTarget(null); refresh();
    } catch (e) { setReplayError(errorMessage(e, '创建回放任务失败')); } finally { setReplaying(false); }
  };

  const columns = useMemo<DataTableColumn<PcapFile>[]>(() => [
    {
      id: 'filename', header: '文件', width: 250,
      cell: (r) => (
        <div className="min-w-0"><div className="flex items-center gap-1.5"><FileArchive size={14} className="shrink-0 text-cyan-400" /><span className="truncate font-mono text-[12px] font-medium text-ink-1" title={r.filename}>{r.filename}</span></div><div className="truncate text-[11px] text-ink-3">#{r.id} · {shortSha(r.sha256, 16)}{r.description ? ` · ${r.description}` : ''}</div></div>
      ),
    },
    { id: 'size', header: '大小 / 包数', width: 130, sortable: false, cell: (r) => (<div className="text-[12px]"><div className="font-mono text-ink-2">{formatBytes(r.size_bytes)}</div><div className="text-[11px] text-ink-3">{r.packet_count != null ? `${r.packet_count} 包` : '包数未知'}</div></div>) },
    { id: 'source', header: '来源 / 接口', width: 140, cell: (r) => (<div className="min-w-0"><div><Tag tone="outline">{sourceLabel(r.source)}</Tag></div><div className="mt-0.5 truncate font-mono text-[11px] text-ink-3">{r.interface || '—'}</div></div>) },
    { id: 'time', header: '抓包时间范围', width: 190, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.start_time)}</div><div className="text-[11px] text-ink-3">至 {formatDateTime(r.end_time)}</div></div>) },
    { id: 'created', header: '入库时间', width: 130, cell: (r) => (<div className="text-[12px]"><div className="text-ink-2">{formatDateTime(r.created_at)}</div><div className="text-[11px] text-ink-3">{formatRelativeTime(r.created_at)}</div></div>) },
    {
      id: 'actions', header: '操作', width: 200,
      cell: (r) => (
        <div className="flex flex-wrap items-center gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Download size={13} />} loading={busyId === `dl:${r.id}`} onClick={() => void handleDownload(r)}>下载</Button>
          <RoleButton size="sm" variant="secondary" icon={<PlayCircle size={13} />} onClick={() => openReplay(r)}>回放</RoleButton>
          <RoleButton size="sm" variant="ghost" icon={<Trash2 size={13} />} aria-label={`删除 PCAP ${r.filename}`} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [busyId, isReleaseEdition]);

  const filterCount = [q.trim(), source].filter(Boolean).length;
  const sourceLabel = (s: string | null | undefined, fallback = '未知') =>
    isReleaseEdition && s === 'demo' ? '内置样本'
      : isReleaseEdition && s === 'replay' ? 'PCAP 回放'
        : PCAP_SOURCE_LABEL[s ?? ''] ?? s ?? fallback;
  return (
    <div className="space-y-4" data-testid="capture-pcaps-tab">
      {pcapsQuery.error ? <OpsErrorBanner error={pcapsQuery.error} onRetry={() => void pcapsQuery.refetch()} title="PCAP 库加载失败" /> : null}
      {!canWrite ? <Banner tone="readonly">当前角色为只读模式：可浏览与下载 PCAP；上传、回放和删除需要分析员（analyst）及以上权限。</Banner> : null}
      <SectionCard padding="none">
        <div className="border-b border-line-1 px-4 py-3">
          <div className="flex flex-wrap items-center gap-2">
            <FilterSearchInput value={q} onChange={(v) => { setQ(v); setPage(1); }} placeholder="搜索文件名 / 描述 / SHA-256…" className="w-64" />
            <Select aria-label="PCAP 来源筛选" className="w-36" value={source} onChange={(e) => { setSource(e.target.value); setPage(1); }}>
              <option value="">全部来源</option><option value="replay">{isReleaseEdition ? 'PCAP 回放' : '回放/演示'}</option><option value="upload">手动上传</option><option value="live">实时抓包</option><option value="manual">手动</option><option value="import">离线导入</option>
            </Select>
            <span className="text-caption text-ink-3">共 {total} 个文件</span>
            <div className="ml-auto flex flex-wrap items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} loading={pcapsQuery.isFetching} onClick={() => void pcapsQuery.refetch()}>刷新</Button>
              {filterCount > 0 ? <Button size="sm" variant="ghost" onClick={() => { setQ(''); setSource(''); setPage(1); }}>重置筛选</Button> : null}
              <Button size="sm" variant="secondary" icon={<PlayCircle size={13} />} onClick={onGoTasks}>采集任务与回放</Button>
              <RoleButton size="sm" variant="primary" icon={<Upload size={13} />} onClick={openUpload}>上传 PCAP</RoleButton>
            </div>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="PCAP 文件" minRole="analyst" busy={batch.busy} deniedTip="批量删除 PCAP 需要分析员及以上权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={pcapsQuery.isLoading} error={pcapsQuery.error ? errorMessage(pcapsQuery.error, '加载失败') : null} onRetry={() => void pcapsQuery.refetch()}
          emptyTitle={filterCount > 0 ? '没有符合条件的 PCAP 文件' : 'PCAP 库为空'}
          emptyDescription={filterCount > 0 ? '尝试放宽搜索关键词或来源筛选。' : (isReleaseEdition ? '上传 .pcap / .pcapng 文件，或通过采集任务与 PCAP 回放生成 PCAP。' : '上传 .pcap / .pcapng 文件，或通过采集任务与演示种子回放生成 PCAP。')}
          emptyAction={filterCount > 0 ? undefined : <RoleButton size="sm" variant="primary" icon={<Upload size={13} />} onClick={openUpload}>上传 PCAP</RoleButton>}
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          sorting={[{ id: sort.replace(/^-/, ''), desc: sort.startsWith('-') }]}
          onSortingChange={(next) => { const first = next[0]; setSort(first ? `${first.desc ? '-' : ''}${first.id}` : '-created_at'); setPage(1); }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      <Modal open={uploadOpen} onOpenChange={setUploadOpen} title="上传 PCAP 文件" description="支持 .pcap / .pcapng；相同 SHA-256 的文件会复用已有记录，不重复存储。" size="md"
        footer={(<><Button size="sm" variant="secondary" onClick={() => setUploadOpen(false)} disabled={uploading}>取消</Button><Button size="sm" variant="primary" loading={uploading} icon={<Upload size={13} />} onClick={() => void submitUpload()}>上传</Button></>)}>
        <div className="space-y-3">
          {uploadError ? <Banner tone="danger">{uploadError}</Banner> : null}
          <div>
            <label className="mb-1 block text-caption text-ink-2" htmlFor="pc-file">PCAP 文件 <span className="text-cinnabar">*</span></label>
            <input id="pc-file" ref={fileInputRef} type="file" accept=".pcap,.pcapng,.cap" className="block w-full cursor-pointer rounded-md border border-line-1 bg-bg-2 px-3 py-2 text-body text-ink-2 file:mr-3 file:rounded file:border-0 file:bg-bg-3 file:px-2 file:py-1 file:text-caption file:text-ink-1" onChange={(e) => { setUploadFile(e.target.files?.[0] ?? null); setUploadError(null); }} />
            {uploadFile ? <div className="mt-1 text-[11px] text-ink-3">已选择：{uploadFile.name}（{formatBytes(uploadFile.size)}）</div> : <div className="mt-1 text-[11px] text-ink-3">单文件大小上限以服务端配置为准。</div>}
          </div>
          <div><label className="mb-1 block text-caption text-ink-2" htmlFor="pc-desc">描述（可选）</label><Input id="pc-desc" value={uploadDesc} onChange={(e) => setUploadDesc(e.target.value)} placeholder="例如：攻击复现样本" maxLength={200} /></div>
          <div><label className="mb-1 block text-caption text-ink-2" htmlFor="pc-iface">采集接口（可选）</label><Input id="pc-iface" value={uploadIface} onChange={(e) => setUploadIface(e.target.value)} placeholder="记录来源网卡名称，例如 eth0" /></div>
        </div>
      </Modal>

      <Modal open={replayTarget !== null} onOpenChange={(o) => { if (!o && !replaying) setReplayTarget(null); }} title="回放 PCAP" description={replayTarget ? `#${replayTarget.id} ${replayTarget.filename}` : undefined} size="sm"
        footer={(<><Button size="sm" variant="secondary" onClick={() => setReplayTarget(null)} disabled={replaying}>取消</Button><Button size="sm" variant="primary" loading={replaying} icon={<PlayCircle size={13} />} onClick={() => void submitReplay()}>开始回放</Button></>)}>
        <div className="space-y-3">
          {replayError ? <Banner tone="danger">{replayError}</Banner> : null}
          <div><label className="mb-1 block text-caption text-ink-2" htmlFor="pr-speed">回放倍速（0.1–100）</label><Input id="pr-speed" type="number" min={0.1} max={100} step={0.1} value={replaySpeed} onChange={(e) => setReplaySpeed(e.target.value)} /></div>
          <p className="text-[11px] text-ink-3">回放将由后端解析器重新解析流量并生成会话与告警；完成后可在「采集任务」查看进度。</p>
        </div>
      </Modal>

      <Drawer open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }} title={detail ? `PCAP #${detail.id}` : `PCAP #${detailId ?? ''}`} description={detail?.filename} size="lg"
        footer={detail ? (<div className="flex flex-wrap gap-2"><Button size="sm" variant="secondary" icon={<Download size={13} />} loading={busyId === `dl:${detail.id}`} onClick={() => void handleDownload(detail)}>下载文件</Button><RoleButton size="sm" variant="primary" icon={<PlayCircle size={13} />} onClick={() => { setDetailId(null); openReplay(detail); }}>回放此 PCAP</RoleButton></div>) : undefined}>
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="PCAP 详情加载失败" /> : null}
        {detailQuery.isLoading && !detail ? <div className="text-body text-ink-3">加载 PCAP 详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5"><Tag tone="outline">{sourceLabel(detail.source, '未知来源')}</Tag>{detail.capture_task_id != null ? <Tag tone="cyan">任务 #{detail.capture_task_id}</Tag> : null}{detail.related_incident_id != null ? <Tag tone="cinnabar">事件 #{detail.related_incident_id}</Tag> : null}{detail.related_alert_id != null ? <Tag tone="gold">告警 #{detail.related_alert_id}</Tag> : null}{detail.related_flow_id != null ? <Tag tone="blue">会话 #{detail.related_flow_id}</Tag> : null}</div>
            <DescriptionList columns={2} items={[
              { label: '文件名', value: detail.filename, mono: true, span: 2 },
              { label: '文件大小', value: formatBytes(detail.size_bytes) },
              { label: '数据包数', value: detail.packet_count != null ? `${detail.packet_count} 包` : '—' },
              { label: 'SHA-256', value: detail.sha256 || '—', mono: true, span: 2 },
              { label: '抓包开始', value: formatDateTime(detail.start_time) },
              { label: '抓包结束', value: formatDateTime(detail.end_time) },
              { label: '来源网卡', value: detail.interface || '—', mono: true },
              { label: '链路类型', value: detail.link_type || '—', mono: true },
              { label: '存储路径', value: detail.storage_path || '—', mono: true, span: 2 },
              { label: '上传人', value: detail.created_by || '—' },
              { label: '入库时间', value: formatDateTime(detail.created_at) },
              { label: '描述', value: detail.description || '—', span: 2 },
            ]} />
            <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">原始元数据</div><CodeBlock code={JSON.stringify(detail, null, 2)} language="json" highlight="json" copyable maxHeight={320} /></div>
            <p className="text-[11px] text-ink-3">PCAP 仅用于取证与回放分析，不在前端执行或解析原始包内容。</p>
          </div>
        ) : null}
      </Drawer>

      <ConfirmDialog open={deleteTarget !== null} onOpenChange={(o) => { if (!o && !busyId?.startsWith('del:')) setDeleteTarget(null); }} title="确认删除 PCAP 文件？" target={deleteTarget ? <span>#{deleteTarget.id} {deleteTarget.filename}</span> : undefined}
        impact={<p>删除后该 PCAP 文件及其存储内容将被移除，相关任务或事件中的引用将无法再下载；此操作不可恢复。</p>} confirmLabel="删除 PCAP" loading={Boolean(busyId?.startsWith('del:'))} onConfirm={() => void submitDelete()} />
      <ConfirmDialog open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }} title={`批量删除 ${batch.count} 个 PCAP 文件？`} target={`已选 ${batch.count} 个 PCAP`}
        impact={<p>未被引用的 PCAP 文件及其存储内容将被移除；仍被告警或攻击链引用的文件会被跳过并保留；此操作不可恢复。</p>}
        confirmLabel="批量删除 PCAP" loading={batch.busy} error={batch.error} onConfirm={() => void batch.confirm()} />
      <Dash />
    </div>
  );
}
