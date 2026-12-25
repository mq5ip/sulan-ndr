// 日志源：syslog / http / file / demo 接入源管理
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CirclePlay, CircleStop, Pencil, Plus, RefreshCw, Send, Trash2 } from 'lucide-react';
import {
  Banner, Button, DataTable, DescriptionList, Drawer, Field, Input, Modal, Select, Tag, Textarea, type DataTableColumn,
} from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { FilterSearchInput, OpsErrorBanner, RoleButton, Dash } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { logsApi } from '@/api/ops/logs';
import { errorMessage } from '@/api/client';
import { formatDateTime, formatRelativeTime } from '@/lib/format';
import { toast } from '@/stores/toast';
import { useIsReleaseEdition } from '@/lib/edition';

export interface LogSourceRow {
  id: number; name: string; description?: string | null; source_type: string; enabled: boolean; bind_host?: string | null;
  port?: number | null; format?: string | null; file_path?: string | null; config?: Record<string, unknown> | null;
  status: string; last_received_at?: string | null; last_error?: string | null;
  received_count?: number; parsed_count?: number; parse_failed_count?: number; created_at?: string | null; updated_at?: string | null;
}

export const SOURCE_TYPE_LABEL: Record<string, string> = { syslog_udp: 'Syslog UDP', syslog_tcp: 'Syslog TCP', http: 'HTTP 推送', file: '文件采集', demo: '演示数据' };
export const SOURCE_TYPE_TONE: Record<string, 'cyan' | 'gold' | 'purple' | 'neutral' | 'orange'> = { syslog_udp: 'cyan', syslog_tcp: 'cyan', http: 'gold', file: 'purple', demo: 'neutral' };
export const SOURCE_STATUS_LABEL: Record<string, string> = { running: '运行中', stopped: '已停止', error: '异常' };
const FORMATS = ['auto', 'rfc3164', 'rfc5424', 'cef', 'leef', 'json', 'kv'];

interface FormState {
  name: string; description: string; source_type: string; enabled: boolean; bind_host: string; port: string; format: string; file_path: string; config: string;
}
const EMPTY_FORM: FormState = { name: '', description: '', source_type: 'syslog_udp', enabled: true, bind_host: '0.0.0.0', port: '', format: 'auto', file_path: '', config: '{}' };

export function LogsSourcesTab({ onViewEntries }: { onViewEntries: (sourceId: number) => void }) {
  const qc = useQueryClient();
  const isReleaseEdition = useIsReleaseEdition();
  const typeLabel = (t: string) => (isReleaseEdition && t === 'demo' ? '内置本地源' : SOURCE_TYPE_LABEL[t] ?? t);
  const sourceTypeOptions = Object.entries(SOURCE_TYPE_LABEL).filter(([k]) => !isReleaseEdition || k !== 'demo');
  const [filters, setFilters] = useState({ q: '', source_type: '', status: '' });
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const query = useMemo(() => {
    const q: Record<string, string | number> = { page, page_size: pageSize };
    if (filters.q) q.q = filters.q;
    if (filters.source_type) q.source_type = filters.source_type;
    if (filters.status) q.status = filters.status;
    return q;
  }, [filters, page, pageSize]);
  const sourcesQuery = useQuery({ queryKey: ['ops', 'logs', 'sources', query], queryFn: () => logsApi.sources(query) });
  const rows: LogSourceRow[] = Array.isArray(sourcesQuery.data?.items) ? sourcesQuery.data.items : [];
  const total: number = sourcesQuery.data?.total ?? 0;

  const [modal, setModal] = useState<{ mode: 'create' } | { mode: 'edit'; row: LogSourceRow } | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<LogSourceRow | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => logsApi.batchDeleteSources(ids),
    onDeleted: () => { setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    entityLabel: '日志源',
  });
  const [detailId, setDetailId] = useState<number | null>(null);
  const [ingestTarget, setIngestTarget] = useState<LogSourceRow | null>(null);
  const [ingestText, setIngestText] = useState('');
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [ingestResult, setIngestResult] = useState<Record<string, unknown> | null>(null);

  const detailQuery = useQuery({ queryKey: ['ops', 'logs', 'source', detailId], queryFn: () => logsApi.source(detailId as number), enabled: detailId !== null });

  const setFilter = (patch: Partial<typeof filters>) => { setFilters((f) => ({ ...f, ...patch })); setPage(1); };
  const openCreate = () => { setForm(EMPTY_FORM); setFormError(null); setModal({ mode: 'create' }); };
  const openEdit = (row: LogSourceRow) => {
    setForm({
      name: row.name, description: row.description ?? '', source_type: row.source_type, enabled: row.enabled,
      bind_host: row.bind_host ?? '0.0.0.0', port: row.port != null ? String(row.port) : '', format: row.format ?? 'auto',
      file_path: row.file_path ?? '', config: JSON.stringify(row.config ?? {}, null, 2),
    });
    setFormError(null);
    setModal({ mode: 'edit', row });
  };

  const saveMut = useMutation({
    mutationFn: () => {
      if (!modal) throw new Error('无表单');
      const name = form.name.trim();
      if (!name) throw new Error('请填写日志源名称');
      let config: Record<string, unknown> = {};
      if (form.config.trim()) {
        try { config = JSON.parse(form.config) as Record<string, unknown>; } catch { throw new Error('高级配置必须是合法的 JSON 对象'); }
        if (!config || typeof config !== 'object' || Array.isArray(config)) throw new Error('高级配置必须是 JSON 对象');
      }
      const body: Record<string, unknown> = {
        name, description: form.description.trim() || null, enabled: form.enabled, format: form.format, config,
      };
      if (form.source_type === 'file') {
        if (!form.file_path.trim()) throw new Error('文件采集必须填写文件路径');
        body.file_path = form.file_path.trim();
      } else { body.file_path = null; }
      if (form.source_type === 'syslog_udp' || form.source_type === 'syslog_tcp' || form.source_type === 'http') {
        body.bind_host = form.bind_host.trim() || '0.0.0.0';
        if (form.port.trim()) {
          const p = Number.parseInt(form.port, 10);
          if (!Number.isFinite(p) || p < 1 || p > 65535) throw new Error('端口必须在 1–65535 之间');
          body.port = p;
        } else body.port = null;
      }
      if (modal.mode === 'create') {
        body.source_type = form.source_type;
        return logsApi.createSource(body);
      }
      return logsApi.updateSource(modal.row.id, body);
    },
    onSuccess: () => { toast.success(modal?.mode === 'create' ? '日志源已创建' : '日志源已更新'); setModal(null); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    onError: (e) => setFormError(errorMessage(e, '保存失败')),
  });

  const toggleMut = useMutation({
    mutationFn: (row: LogSourceRow) => row.status === 'running' ? logsApi.stopSource(row.id) : logsApi.startSource(row.id),
    onSuccess: (_d, row) => { toast.success(row.status === 'running' ? `已停止 ${row.name}` : `已启动 ${row.name}`); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    onError: (e) => toast.error(errorMessage(e, '操作失败')),
  });
  const deleteMut = useMutation({
    mutationFn: (row: LogSourceRow) => logsApi.deleteSource(row.id),
    onSuccess: () => { toast.success('日志源已删除'); setDeleteTarget(null); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });
  const ingestMut = useMutation({
    mutationFn: () => {
      if (!ingestTarget) throw new Error('未选择日志源');
      if (!ingestText.trim()) throw new Error('请输入要推送的日志内容');
      return logsApi.ingest(ingestTarget.id, ingestText);
    },
    onSuccess: (data) => {
      setIngestResult(data);
      toast.success('日志已推送');
      void qc.invalidateQueries({ queryKey: ['ops', 'logs'] });
    },
    onError: (e) => setIngestError(errorMessage(e, '推送失败')),
  });

  const columns = useMemo<DataTableColumn<LogSourceRow>[]>(() => [
    {
      id: 'name', header: '日志源',
      cell: (r) => (<div className="min-w-0"><div className="flex items-center gap-1.5"><span className="truncate font-medium text-ink-1">{r.name}</span><Tag tone={SOURCE_TYPE_TONE[r.source_type] ?? 'neutral'}>{typeLabel(r.source_type)}</Tag></div><div className="truncate text-[11px] text-ink-3">{r.description || `#${r.id}`}</div></div>),
    },
    {
      id: 'endpoint', header: '监听 / 来源',
      cell: (r) => {
        if (r.source_type === 'file') return <span className="break-all font-mono text-[12px] text-ink-2">{r.file_path || '—'}</span>;
        if (r.source_type === 'demo') return <span className="text-[12px] text-ink-3">{isReleaseEdition ? '内置本地源' : '内置演示日志'}</span>;
        return <span className="font-mono text-[12px] text-ink-2">{r.bind_host || '0.0.0.0'}:{r.port ?? (r.source_type === 'http' ? 'HTTP API' : '5514')}</span>;
      },
    },
    { id: 'format', header: '格式', width: 96, cell: (r) => <span className="font-mono text-[12px] text-ink-2">{(r.format || 'auto').toUpperCase()}</span> },
    { id: 'status', header: '状态', width: 96, cell: (r) => <Tag tone={r.status === 'running' ? 'ok' : r.status === 'error' ? 'cinnabar' : 'neutral'}>{SOURCE_STATUS_LABEL[r.status] ?? r.status}</Tag> },
    {
      id: 'counts', header: '接收 / 解析', width: 150,
      cell: (r) => (<div className="text-[12px]"><div className="font-mono text-ink-1">{r.received_count ?? 0} 条</div><div className="text-[11px] text-ink-3">已解析 {r.parsed_count ?? 0}{(r.parse_failed_count ?? 0) > 0 ? <span className="text-cinnabar-300"> · 失败 {r.parse_failed_count}</span> : null}</div></div>),
    },
    { id: 'last_received_at', header: '最近接收', width: 130, cell: (r) => r.last_received_at ? <div><div className="text-ink-2">{formatRelativeTime(r.last_received_at)}</div>{r.last_error ? <div className="truncate text-[11px] text-cinnabar-300" title={r.last_error}>异常</div> : null}</div> : <span className="text-ink-3">尚无数据</span> },
    {
      id: 'actions', header: '操作', align: 'right', width: 300,
      cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={r.status === 'running' ? <CircleStop size={13} /> : <CirclePlay size={13} />} loading={toggleMut.isPending && toggleMut.variables?.id === r.id} onClick={() => toggleMut.mutate(r)}>{r.status === 'running' ? '停止' : '启动'}</RoleButton>
          {r.source_type === 'http' ? <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Send size={13} />} onClick={() => { setIngestTarget(r); setIngestText(''); setIngestError(null); setIngestResult(null); }}>推送</RoleButton> : null}
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Pencil size={13} />} disabled={r.status === 'running'} disabledTip={r.status === 'running' ? '运行中的日志源需先停止再修改类型/地址/端口' : undefined} onClick={() => openEdit(r)}>编辑</RoleButton>
          <RoleButton minRole="admin" size="sm" variant="ghost" icon={<Trash2 size={13} />} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [toggleMut.isPending, toggleMut.variables, isReleaseEdition]);

  const detail = detailQuery.data as Record<string, any> | undefined;
  const failures: Record<string, any>[] = Array.isArray(detail?.recent_failures) ? detail.recent_failures : [];

  return (
    <div className="space-y-4">
      {sourcesQuery.error ? <OpsErrorBanner error={sourcesQuery.error} onRetry={() => void sourcesQuery.refetch()} title="日志源加载失败" /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <FilterSearchInput value={filters.q} onChange={(v) => setFilter({ q: v })} placeholder="搜索日志源名称 / 描述…" />
          <Select aria-label="类型筛选" className="w-36" value={filters.source_type} onChange={(e) => setFilter({ source_type: e.target.value })}>
            <option value="">全部类型</option>
            {sourceTypeOptions.map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          <Select aria-label="状态筛选" className="w-28" value={filters.status} onChange={(e) => setFilter({ status: e.target.value })}>
            <option value="">全部状态</option>
            {Object.entries(SOURCE_STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          {(filters.q || filters.source_type || filters.status) ? <Button size="sm" variant="ghost" onClick={() => { setFilters({ q: '', source_type: '', status: '' }); setPage(1); }}>重置筛选</Button> : null}
          <div className="ml-auto flex items-center gap-2">
            <span className="text-caption text-ink-3">共 {total} 个日志源</span>
            <Button size="sm" variant="secondary" icon={<RefreshCw size={13} />} loading={sourcesQuery.isFetching} onClick={() => void sourcesQuery.refetch()}>刷新</Button>
            <RoleButton minRole="admin" size="sm" icon={<Plus size={14} />} onClick={openCreate}>新建日志源</RoleButton>
          </div>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="日志源" minRole="admin" busy={batch.busy} deniedTip="批量删除日志源需要管理员权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={sourcesQuery.isLoading} error={sourcesQuery.error ? errorMessage(sourcesQuery.error, '加载失败') : null} onRetry={() => void sourcesQuery.refetch()}
          emptyTitle="尚未配置日志源" emptyDescription="接入 syslog、HTTP 推送或日志文件，把边界设备与主机日志纳入融合分析。"
          serverPagination={{ page, pageSize, total, onPageChange: setPage, onPageSizeChange: (s) => { setPageSize(s); setPage(1); } }}
          onRowClick={(r) => setDetailId(r.id)}
        />
      </SectionCard>

      {/* 新建/编辑日志源 */}
      <Modal
        open={modal !== null} onOpenChange={(o) => { if (!o) { setModal(null); setFormError(null); } }}
        title={modal?.mode === 'edit' ? `编辑日志源 · ${modal.row.name}` : '新建日志源'}
        description={isReleaseEdition ? '日志源支持 Syslog UDP/TCP 监听、HTTP 推送与目录文件采集。' : '日志源支持 Syslog UDP/TCP 监听、HTTP 推送、目录文件采集与内置演示数据。'} size="lg"
        footer={<><Button variant="ghost" onClick={() => setModal(null)}>取消</Button><Button variant="primary" loading={saveMut.isPending} onClick={() => { setFormError(null); saveMut.mutate(); }}>{modal?.mode === 'edit' ? '保存修改' : '创建日志源'}</Button></>}
      >
        <div className="space-y-3">
          {formError ? <Banner tone="danger">{formError}</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="名称" required><Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="例如 边界防火墙 syslog" maxLength={128} /></Field>
            <Field label="接入类型" required hint={modal?.mode === 'edit' ? '运行中不可修改' : undefined}>
              <Select value={form.source_type} onChange={(e) => setForm({ ...form, source_type: e.target.value })} disabled={modal?.mode === 'edit' && modal.row.status === 'running'}>
                {sourceTypeOptions.map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </Select>
            </Field>
          </div>
          <Field label="描述" hint="可选，说明日志来源设备与用途"><Input value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} placeholder="例如 出口防火墙与边界 VPN 日志" maxLength={1000} /></Field>
          {(form.source_type === 'syslog_udp' || form.source_type === 'syslog_tcp' || form.source_type === 'http') ? (
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="监听地址" hint="默认 0.0.0.0"><Input value={form.bind_host} onChange={(e) => setForm({ ...form, bind_host: e.target.value })} placeholder="0.0.0.0" /></Field>
              <Field label="监听端口" hint={form.source_type === 'http' ? 'HTTP 推送源端口可选（走 API 推送）' : '留空使用默认 5514'}>
                <Input type="number" min={1} max={65535} value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} placeholder="5514" />
              </Field>
            </div>
          ) : null}
          {form.source_type === 'file' ? (
            <Field label="文件路径" required hint="必须位于服务端数据目录的 logs 子目录内（<data_dir>/logs/…）">
              <Input value={form.file_path} onChange={(e) => setForm({ ...form, file_path: e.target.value })} placeholder="logs/firewall.log" />
            </Field>
          ) : null}
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="日志格式" hint="auto 自动识别">
              <Select value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value })}>
                {FORMATS.map((f) => <option key={f} value={f}>{f === 'auto' ? 'auto（自动识别）' : f.toUpperCase()}</option>)}
              </Select>
            </Field>
            <Field label="启用状态">
              <Select value={form.enabled ? 'true' : 'false'} onChange={(e) => setForm({ ...form, enabled: e.target.value === 'true' })}>
                <option value="true">启用</option><option value="false">停用</option>
              </Select>
            </Field>
          </div>
          <Field label="高级配置（JSON）" hint="可选；不同来源的附加选项，例如解析规则参数">
            <Textarea rows={3} value={form.config} onChange={(e) => setForm({ ...form, config: e.target.value })} className="font-mono text-[12px]" placeholder="{}" />
          </Field>
        </div>
      </Modal>

      {/* HTTP 推送 */}
      <Modal
        open={ingestTarget !== null} onOpenChange={(o) => { if (!o) { setIngestTarget(null); setIngestResult(null); setIngestError(null); } }}
        title={`推送日志 · ${ingestTarget?.name ?? ''}`} description="向 HTTP 日志源提交原始日志文本（单次 ≤ 5MB），服务端按日志源格式解析。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setIngestTarget(null)}>关闭</Button><Button variant="primary" loading={ingestMut.isPending} onClick={() => { setIngestError(null); setIngestResult(null); ingestMut.mutate(); }}>推送</Button></>}
      >
        <div className="space-y-3">
          {ingestError ? <Banner tone="danger">{ingestError}</Banner> : null}
          <Field label="日志内容" required hint="每行一条日志，例如 JSON / CEF / KV 或 syslog 文本">
            <Textarea rows={8} value={ingestText} onChange={(e) => setIngestText(e.target.value)} className="font-mono text-[12px]" placeholder='{"event_time":"2026-01-01T00:00:00Z","src_ip":"10.0.0.1","message":"test"}' />
          </Field>
          {ingestResult ? (
            <Banner tone="info">推送完成：接收 {String(ingestResult.received ?? ingestResult.total ?? '—')} 条，解析 {String(ingestResult.parsed ?? '—')} 条，失败 {String(ingestResult.failed ?? 0)} 条</Banner>
          ) : null}
        </div>
      </Modal>

      {/* 删除确认 */}
      <Modal
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}
        title="删除日志源" description="删除日志源将级联删除其全部已入库日志，且不可恢复。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setDeleteTarget(null)}>取消</Button><Button variant="danger" loading={deleteMut.isPending} onClick={() => deleteTarget && deleteMut.mutate(deleteTarget)}>确认删除</Button></>}
      >
        {deleteTarget ? <p className="text-body text-ink-2">确定删除日志源 <span className="font-medium text-ink-1">{deleteTarget.name}</span> 吗？其已收录的日志条目将一并删除。</p> : null}
      </Modal>
      <Modal
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 个日志源？`} description="删除日志源将级联删除其全部已入库日志，且不可恢复。" size="sm"
        footer={<><Button variant="ghost" onClick={batch.cancel} disabled={batch.busy}>取消</Button><Button variant="danger" loading={batch.busy} onClick={() => void batch.confirm()}>确认删除 {batch.count} 个</Button></>}
      >
        {batch.error ? <Banner tone="danger">{batch.error}</Banner> : null}
        <p className="text-body text-ink-2">已选 <span className="font-mono font-medium text-ink-1">{batch.count}</span> 个日志源，其已收录的日志条目将一并删除。</p>
      </Modal>

      {/* 日志源详情 */}
      <Drawer
        open={detailId !== null} onOpenChange={(o) => { if (!o) setDetailId(null); }}
        title={detail?.name ? `日志源详情 · ${detail.name}` : '日志源详情'} description={detail ? `${typeLabel(detail.source_type)} · #${detail.id}` : undefined}
        size="lg"
        footer={detail ? <div className="flex items-center gap-2"><Button size="sm" variant="secondary" icon={<Send size={13} />} onClick={() => { void qc.invalidateQueries({ queryKey: ['ops', 'logs', 'source', detailId] }); }}>刷新</Button><Button size="sm" variant="primary" onClick={() => { const id = Number(detail.id); setDetailId(null); onViewEntries(id); }}>查看该源日志</Button></div> : undefined}
      >
        {detailQuery.error ? <OpsErrorBanner error={detailQuery.error} onRetry={() => void detailQuery.refetch()} title="详情加载失败" /> : null}
        {detailQuery.isLoading ? <div className="text-body text-ink-3">加载日志源详情…</div> : null}
        {detail ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone={detail.status === 'running' ? 'ok' : detail.status === 'error' ? 'cinnabar' : 'neutral'}>{SOURCE_STATUS_LABEL[detail.status] ?? detail.status}</Tag>
              <Tag tone={SOURCE_TYPE_TONE[detail.source_type] ?? 'neutral'}>{typeLabel(detail.source_type)}</Tag>
              <Tag tone="outline">格式 {(detail.format || 'auto').toUpperCase()}</Tag>
              {detail.enabled ? <Tag tone="ok">已启用</Tag> : <Tag tone="neutral">已停用</Tag>}
            </div>
            <DescriptionList columns={2} items={[
              { label: '名称', value: detail.name },
              { label: 'ID', value: `#${detail.id}`, mono: true },
              { label: '监听地址', value: detail.source_type === 'file' ? detail.file_path || '—' : detail.source_type === 'demo' ? (isReleaseEdition ? '内置本地源' : '内置演示') : `${detail.bind_host || '0.0.0.0'}:${detail.port ?? '—'}`, mono: detail.source_type !== 'demo' },
              { label: '描述', value: detail.description || '—' },
              { label: '接收条数', value: String(detail.received_count ?? 0), mono: true },
              { label: '解析条数', value: String(detail.parsed_count ?? 0), mono: true },
              { label: '解析失败', value: String(detail.parse_failed_count ?? 0), mono: true },
              { label: '最近接收', value: detail.last_received_at ? formatDateTime(detail.last_received_at) : '—' },
              { label: '创建时间', value: formatDateTime(detail.created_at) },
              { label: '更新时间', value: formatDateTime(detail.updated_at) },
              { label: '最近错误', value: detail.last_error || '—', span: 2 },
            ]} />
            <div>
              <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">最近解析失败样本</div>
              {failures.length === 0 ? <div className="rounded-md border border-line-1 bg-bg-1 px-3 py-4 text-center text-body text-ink-3">暂无解析失败记录</div> : (
                <div className="space-y-2">{failures.map((f, i) => (
                  <div key={f.id ?? i} className="rounded-md border border-line-1 bg-bg-1 p-2.5">
                    <div className="mb-1 flex items-center gap-2 text-[11px] text-ink-3"><span className="font-mono">#{f.id ?? '—'}</span><span>{f.event_time ? formatDateTime(f.event_time) : ''}</span>{f.parse_error ? <span className="text-cinnabar-300">{String(f.parse_error)}</span> : null}</div>
                    <pre className="max-h-24 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-ink-2">{String(f.raw ?? f.message ?? '')}</pre>
                  </div>
                ))}</div>
              )}
            </div>
            {detail.config && Object.keys(detail.config).length > 0 ? (
              <div><div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">高级配置</div><pre className="overflow-auto rounded-md border border-line-1 bg-bg-0 p-3 font-mono text-[12px] text-ink-2">{JSON.stringify(detail.config, null, 2)}</pre></div>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}

export { Dash };
