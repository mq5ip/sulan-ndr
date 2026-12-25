// 报告中心：安全日报/周报/事件/自定义报告的生成、预览与下载
import { useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Download, Eye, FileText, FilePlus2, RefreshCw, Trash2 } from 'lucide-react';
import {
  Banner, Button, CodeBlock, DataTable, DateRangePicker, Drawer, FallbackBadge, Field, Input, Modal, Select, Tag, Textarea,
  type DataTableColumn,
} from '@/components/ui';
import { PageHeader, SectionCard, StatCard } from '@/components/domain';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useListQuery } from '@/hooks/useListQuery';
import { OpsErrorBanner, RoleButton, useOpsRole } from '@/components/ops/common';
import { BatchDeleteBar } from '@/components/ops/BatchDeleteBar';
import { useBatchDelete } from '@/hooks/useBatchDelete';
import { aiApi, type Rec, type ReportDownloadFormat } from '@/api/ops/ai';
import { incidentsApi } from '@/api/ops/incidents';
import { errorMessage } from '@/api/client';
import { formatDateTime } from '@/lib/format';
import { toast } from '@/stores/toast';

const TYPE_LABEL: Record<string, string> = { daily: '每日报告', weekly: '每周报告', incident: '事件报告', custom: '自定义报告' };
const TYPE_TONE: Record<string, 'cyan' | 'gold' | 'cinnabar' | 'purple'> = { daily: 'cyan', weekly: 'gold', incident: 'cinnabar', custom: 'purple' };
const STATUS_LABEL: Record<string, string> = { generating: '生成中', ready: '已生成', failed: '生成失败' };
const STATUS_TONE: Record<string, 'cyan' | 'ok' | 'cinnabar'> = { generating: 'cyan', ready: 'ok', failed: 'cinnabar' };
const FORMAT_LABEL: Record<string, string> = {
  markdown: 'Markdown', md: 'Markdown', json: 'JSON', docx: 'Word (.docx)', word: 'Word (.docx)', pdf: 'PDF (.pdf)',
};
const FORMAT_OPTIONS: { value: 'markdown' | 'json' | 'docx' | 'pdf'; label: string }[] = [
  { value: 'markdown', label: 'Markdown' },
  { value: 'json', label: 'JSON' },
  { value: 'docx', label: 'Word (.docx)' },
  { value: 'pdf', label: 'PDF (.pdf)' },
];
const DOWNLOAD_FORMATS: ReportDownloadFormat[] = ['md', 'json', 'docx', 'pdf'];
const PREVIEW_DOWNLOAD_LABEL: Record<ReportDownloadFormat, string> = { md: '下载 MD', json: '下载 JSON', docx: '下载 Word', pdf: '下载 PDF' };

function normalizeFormat(value: unknown): 'markdown' | 'json' | 'docx' | 'pdf' {
  const f = String(value ?? 'markdown').trim().toLowerCase();
  if (f === 'json') return 'json';
  if (f === 'docx' || f === 'word') return 'docx';
  if (f === 'pdf') return 'pdf';
  return 'markdown';
}
function formatLabel(value: unknown): string {
  const f = String(value ?? '').trim().toLowerCase();
  return FORMAT_LABEL[f] ?? (f || 'Markdown');
}

function reportFormat(r: Rec): 'markdown' | 'json' {
  return normalizeFormat(r.format) === 'json' ? 'json' : 'markdown';
}
function defaultPeriod(reportType: string): { start: string; end: string } {
  const end = new Date();
  const start = new Date(end.getTime() - (reportType === 'weekly' ? 7 : 1) * 24 * 3600 * 1000);
  return { start: start.toISOString(), end: end.toISOString() };
}

export default function ReportsPage() {
  useDocumentTitle('报告中心');
  const qc = useQueryClient();
  const { canWrite } = useOpsRole();
  const list = useListQuery(
    { report_type: '', status: '' },
    { defaultSort: '-created_at', defaultPageSize: 20, sortFieldMap: { created_at: 'created_at', report_type: 'report_type', title: 'title' } },
  );
  const reportsQuery = useQuery({ queryKey: ['ops', 'reports', list.query], queryFn: () => aiApi.reports(list.query) });
  const rows: Rec[] = Array.isArray(reportsQuery.data?.items) ? reportsQuery.data.items : [];
  const total: number = reportsQuery.data?.total ?? 0;

  const [genOpen, setGenOpen] = useState(false);
  const [genForm, setGenForm] = useState({ report_type: 'daily', title: '', format: 'markdown', ref_id: '', prompt: '', start: '', end: '' });
  const [genError, setGenError] = useState<string | null>(null);
  const [previewId, setPreviewId] = useState<number | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Rec | null>(null);
  const [downloading, setDownloading] = useState<string | null>(null);
  const batch = useBatchDelete({
    remove: (ids) => aiApi.batchDeleteReports(ids),
    onDeleted: () => {
      setDeleteTarget(null);
      if (previewId !== null && batch.selected.has(String(previewId))) setPreviewId(null);
      void qc.invalidateQueries({ queryKey: ['ops', 'reports'] });
    },
    entityLabel: '报告',
  });

  const incidentsQuery = useQuery({
    queryKey: ['ops', 'reports', 'incident-options'],
    queryFn: () => incidentsApi.list({ page: 1, page_size: 50, sort: '-last_seen' }),
    enabled: genOpen && genForm.report_type === 'incident',
  });
  const incidentOptions: Rec[] = Array.isArray(incidentsQuery.data?.items) ? incidentsQuery.data.items : [];

  const previewQuery = useQuery({
    queryKey: ['ops', 'reports', 'detail', previewId],
    queryFn: () => aiApi.getReport(previewId as number),
    enabled: previewId !== null,
  });
  const preview = previewQuery.data;

  const openGenerate = () => {
    const p = defaultPeriod('daily');
    setGenForm({ report_type: 'daily', title: '', format: 'markdown', ref_id: '', prompt: '', start: p.start, end: p.end });
    setGenError(null);
    setGenOpen(true);
  };

  const generateMut = useMutation({
    mutationFn: () => {
      const body: Rec = { report_type: genForm.report_type, format: genForm.format };
      if (genForm.title.trim()) body.title = genForm.title.trim();
      if (genForm.prompt.trim()) body.prompt = genForm.prompt.trim();
      if (genForm.report_type === 'incident') {
        if (!genForm.ref_id) throw new Error('请选择要生成报告的事件');
        body.ref_type = 'incident';
        body.ref_id = genForm.ref_id;
      } else if (genForm.start && genForm.end) {
        body.period_start = genForm.start;
        body.period_end = genForm.end;
      }
      return aiApi.createReport(body);
    },
    onSuccess: (data) => {
      toast.success('报告已生成');
      setGenOpen(false);
      void qc.invalidateQueries({ queryKey: ['ops', 'reports'] });
      if (data?.id) setPreviewId(Number(data.id));
    },
    onError: (e) => setGenError(errorMessage(e, '生成报告失败')),
  });

  const deleteMut = useMutation({
    mutationFn: (id: number) => aiApi.deleteReport(id),
    onSuccess: () => { toast.success('报告已删除'); setDeleteTarget(null); if (previewId) setPreviewId(null); void qc.invalidateQueries({ queryKey: ['ops', 'reports'] }); },
    onError: (e) => toast.error(errorMessage(e, '删除失败')),
  });

  const download = async (r: Rec, fmt: ReportDownloadFormat) => {
    setDownloading(`${r.id}-${fmt}`);
    try {
      await aiApi.downloadReport(Number(r.id), fmt, `${r.report_uid || `report-${r.id}`}.${fmt}`);
      toast.success(`已下载 ${fmt.toUpperCase()} 文件`);
    } catch (e) {
      toast.error(errorMessage(e, '下载失败'));
    } finally {
      setDownloading(null);
    }
  };

  const columns = useMemo<DataTableColumn<Rec>[]>(() => [
    {
      id: 'title', header: '报告', sortable: true,
      cell: (r) => (
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="truncate font-medium text-ink-1">{r.title}</span>
            {r.is_fallback ? <FallbackBadge /> : <Tag tone="cyan">AI</Tag>}
          </div>
          <div className="truncate font-mono text-[11px] text-ink-3">{r.report_uid}{r.ref_type === 'incident' ? ` · 事件 #${r.ref_id}` : ''}</div>
        </div>
      ),
    },
    { id: 'report_type', header: '类型', sortable: true, width: 110, cell: (r) => <Tag tone={TYPE_TONE[r.report_type] ?? 'neutral'}>{TYPE_LABEL[r.report_type] ?? r.report_type}</Tag> },
    { id: 'format', header: '格式', width: 112, cell: (r) => <span className="text-[12px] text-ink-2">{formatLabel(r.format)}</span> },
    { id: 'status', header: '状态', width: 96, cell: (r) => <Tag tone={STATUS_TONE[r.status] ?? 'neutral'}>{STATUS_LABEL[r.status] ?? r.status}</Tag> },
    {
      id: 'period', header: '统计周期',
      cell: (r) => (<div className="font-mono text-[11px] leading-relaxed text-ink-3"><div>{formatDateTime(r.period_start)}</div><div>→ {formatDateTime(r.period_end)}</div></div>),
    },
    { id: 'provider', header: '生成引擎', width: 120, cell: (r) => r.is_fallback ? <span className="text-[12px] text-gold-300">本地降级</span> : (<div><div className="text-[12px] text-ink-2">{r.provider || '—'}</div><div className="truncate text-[11px] text-ink-3">{r.model || ''}</div></div>) },
    { id: 'created_at', header: '生成时间', sortable: true, width: 150, cell: (r) => <span className="font-mono text-[12px] text-ink-3">{formatDateTime(r.created_at)}</span> },
    {
      id: 'actions', header: '操作', align: 'right', width: 396,
      cell: (r) => (
        <div className="flex items-center justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <Button size="sm" variant="ghost" icon={<Eye size={13} />} onClick={() => setPreviewId(Number(r.id))}>预览</Button>
          {DOWNLOAD_FORMATS.map((fmt) => (
            <Button key={fmt} size="sm" variant="ghost" icon={<Download size={13} />} title={`下载 ${FORMAT_LABEL[fmt]} 文件`} loading={downloading === `${r.id}-${fmt}`} disabled={r.status !== 'ready'} onClick={() => void download(r, fmt)}>{fmt.toUpperCase()}</Button>
          ))}
          <RoleButton minRole="analyst" size="sm" variant="ghost" icon={<Trash2 size={13} />} disabled={deleteTarget !== null} onClick={() => setDeleteTarget(r)}>删除</RoleButton>
        </div>
      ),
    },
  ], [downloading, deleteTarget]);

  const readyCount = rows.filter((r) => r.status === 'ready').length;
  const fallbackCount = rows.filter((r) => r.is_fallback).length;
  const incidentCount = rows.filter((r) => r.report_type === 'incident').length;
  const previewIsJson = preview ? reportFormat(preview) === 'json' : false;

  return (
    <div className="animate-tj-fade-in space-y-4" data-testid="reports-page">
      <PageHeader
        title="报告中心"
        icon={<FileText size={20} />}
        description="基于已入库的告警、事件、攻击链、IOC、响应动作与流量数据自动汇总安全报告；AI 不可用时自动降级为本地模板，仍可正常生成与导出。"
        actions={(
          <div className="flex items-center gap-2">
            <Button variant="secondary" size="sm" icon={<RefreshCw size={13} />} loading={reportsQuery.isFetching} onClick={() => void reportsQuery.refetch()}>刷新</Button>
            <RoleButton minRole="analyst" size="sm" icon={<FilePlus2 size={14} />} onClick={openGenerate}>生成报告</RoleButton>
          </div>
        )}
      />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="报告总数" value={total} unit="份" icon={<FileText size={16} />} hint="全部已生成记录" tone="cyan" loading={reportsQuery.isLoading} />
        <StatCard label="已生成（本页）" value={readyCount} unit="份" icon={<FileText size={16} />} hint={`生成中/失败 ${Math.max(0, rows.length - readyCount)} 份`} tone="ok" loading={reportsQuery.isLoading} />
        <StatCard label="本地降级生成" value={fallbackCount} unit="份" icon={<FileText size={16} />} hint="未调用远端模型" tone="gold" loading={reportsQuery.isLoading} />
        <StatCard label="事件报告" value={incidentCount} unit="份" icon={<FileText size={16} />} hint="关联单个安全事件" tone="cinnabar" loading={reportsQuery.isLoading} />
      </div>
      {reportsQuery.error ? <OpsErrorBanner error={reportsQuery.error} onRetry={() => void reportsQuery.refetch()} title="报告列表加载失败" /> : null}
      <SectionCard padding="none">
        <div className="flex flex-wrap items-center gap-2 border-b border-line-1 px-4 py-3">
          <Select aria-label="报告类型筛选" className="w-36" value={list.filters.report_type} onChange={(e) => list.setFilter('report_type', e.target.value)}>
            <option value="">全部类型</option>
            {Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          <Select aria-label="状态筛选" className="w-32" value={list.filters.status} onChange={(e) => list.setFilter('status', e.target.value)}>
            <option value="">全部状态</option>
            {Object.entries(STATUS_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </Select>
          {list.activeCount > 0 ? <Button size="sm" variant="ghost" onClick={list.reset}>重置筛选 ({list.activeCount})</Button> : null}
          <span className="ml-auto text-caption text-ink-3">共 {total} 份报告</span>
        </div>
        <BatchDeleteBar count={batch.count} entityLabel="报告" minRole="analyst" busy={batch.busy} deniedTip="批量删除报告需要分析员及以上权限" onDelete={batch.ask} onClear={batch.clear} />
        <DataTable
          columns={columns} data={rows} rowKey={(r) => String(r.id)}
          selectedKeys={batch.selected} onSelectionChange={batch.setSelected}
          loading={reportsQuery.isLoading} error={reportsQuery.error ? errorMessage(reportsQuery.error, '加载失败') : null} onRetry={() => void reportsQuery.refetch()}
          emptyTitle="暂无报告" emptyDescription="点击「生成报告」创建第一份安全日报、周报或事件分析报告。"
          emptyAction={canWrite ? <Button size="sm" icon={<FilePlus2 size={14} />} onClick={openGenerate}>生成报告</Button> : undefined}
          serverPagination={{ page: list.page, pageSize: list.pageSize, total, onPageChange: list.setPage, onPageSizeChange: list.setPageSize }}
          sorting={list.sorting} onSortingChange={list.makeSortHandler({ created_at: 'created_at', report_type: 'report_type', title: 'title' })}
          onRowClick={(r) => setPreviewId(Number(r.id))}
        />
      </SectionCard>

      {/* 生成报告 */}
      <Modal
        open={genOpen} onOpenChange={(o) => { setGenOpen(o); if (!o) setGenError(null); }}
        title="生成安全报告" description="同步汇总统计并生成报告；远端模型不可用时自动降级为本地模板。" size="lg"
        footer={<><Button variant="ghost" onClick={() => setGenOpen(false)}>取消</Button><Button variant="primary" icon={<FilePlus2 size={14} />} loading={generateMut.isPending} onClick={() => { setGenError(null); generateMut.mutate(); }}>{generateMut.isPending ? '生成中…' : '生成报告'}</Button></>}
      >
        <div className="space-y-3">
          {genError ? <Banner tone="danger">{genError}</Banner> : null}
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label="报告类型" required>
              <Select aria-label="报告类型" value={genForm.report_type} onChange={(e) => { const t = e.target.value; const p = defaultPeriod(t); setGenForm({ ...genForm, report_type: t, start: p.start, end: p.end, ref_id: '' }); }}>
                {Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </Select>
            </Field>
            <Field label="输出格式" required>
              <Select aria-label="输出格式" value={genForm.format} onChange={(e) => setGenForm({ ...genForm, format: e.target.value })}>
                {FORMAT_OPTIONS.map((opt) => <option key={opt.value} value={opt.value}>{opt.label}</option>)}
              </Select>
            </Field>
            <Field label="报告标题" hint="留空自动命名">
              <Input value={genForm.title} onChange={(e) => setGenForm({ ...genForm, title: e.target.value })} placeholder="例如 每日安全简报" maxLength={255} />
            </Field>
          </div>
          {genForm.report_type === 'incident' ? (
            <Field label="关联事件" required hint="选择要生成分析报告的安全事件（incident）">
              <Select value={genForm.ref_id} onChange={(e) => setGenForm({ ...genForm, ref_id: e.target.value })}>
                <option value="">{incidentsQuery.isLoading ? '加载事件中…' : incidentOptions.length ? '请选择事件…' : '暂无可选事件'}</option>
                {incidentOptions.map((inc: Rec) => <option key={inc.id} value={String(inc.id)}>#{inc.id} · {inc.title}（{inc.severity}）</option>)}
              </Select>
            </Field>
          ) : (
            <Field label="统计周期" hint="默认：日报近 24 小时 / 周报近 7 天；最长 366 天">
              <DateRangePicker start={genForm.start} end={genForm.end} onChange={(v) => setGenForm({ ...genForm, start: v.start, end: v.end })} />
            </Field>
          )}
          <Field label="补充提示词（可选）" hint="最多 2000 字，用于提示 AI 关注重点；降级模式下不影响本地汇总">
            <Textarea rows={3} value={genForm.prompt} onChange={(e) => setGenForm({ ...genForm, prompt: e.target.value })} placeholder="例如：重点分析横向移动与 C2 通信风险，并给出处置优先级建议…" maxLength={2000} />
          </Field>
        </div>
      </Modal>

      {/* 报告预览 */}
      <Drawer
        open={previewId !== null} onOpenChange={(o) => { if (!o) setPreviewId(null); }}
        title={preview?.title || '报告预览'} description={preview ? `${TYPE_LABEL[preview.report_type] ?? preview.report_type} · ${preview.report_uid}` : undefined}
        size="xl"
        headerExtra={preview ? (
          <div className="flex flex-wrap items-center gap-2">
            {DOWNLOAD_FORMATS.map((fmt) => (
              <Button key={fmt} size="sm" variant="secondary" icon={<Download size={13} />} loading={downloading === `${preview.id}-${fmt}`} disabled={preview.status !== 'ready'} onClick={() => void download(preview, fmt)}>{PREVIEW_DOWNLOAD_LABEL[fmt]}</Button>
            ))}
          </div>
        ) : undefined}
      >
        {previewQuery.error ? <OpsErrorBanner error={previewQuery.error} onRetry={() => void previewQuery.refetch()} title="报告加载失败" /> : null}
        {previewQuery.isLoading ? <div className="text-body text-ink-3">加载报告内容…</div> : null}
        {preview ? (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-1.5">
              <Tag tone={TYPE_TONE[preview.report_type] ?? 'neutral'}>{TYPE_LABEL[preview.report_type] ?? preview.report_type}</Tag>
              <Tag tone={STATUS_TONE[preview.status] ?? 'neutral'}>{STATUS_LABEL[preview.status] ?? preview.status}</Tag>
              {preview.is_fallback ? <FallbackBadge /> : <Tag tone="cyan">AI · {preview.provider || '—'}</Tag>}
              <Tag tone="outline">周期 {formatDateTime(preview.period_start)} → {formatDateTime(preview.period_end)}</Tag>
            </div>
            {preview.error ? <Banner tone="warn">生成过程提示：{preview.error}</Banner> : null}
            {preview.status !== 'ready' ? (
              <Banner tone="warn">{preview.status === 'generating' ? '报告仍在生成中，请稍后重试加载。' : '报告生成失败，可重新生成一份报告。'}</Banner>
            ) : previewIsJson ? (
              <CodeBlock code={typeof preview.content_json === 'string' ? preview.content_json : JSON.stringify(preview.content_json ?? {}, null, 2)} language="json" maxHeight={620} lineNumbers />
            ) : (
              <div className="rounded-md border border-line-1 bg-bg-1 p-4">
                <div className="mb-3 flex items-center gap-2 text-caption text-ink-3"><FileText size={13} /> 报告正文（Markdown）</div>
                <CodeBlock code={String(preview.content_markdown || '（报告正文为空）')} language="markdown" wrap maxHeight={620} />
              </div>
            )}
          </div>
        ) : null}
      </Drawer>

      {/* 删除确认 */}
      <Modal
        open={deleteTarget !== null} onOpenChange={(o) => { if (!o) setDeleteTarget(null); }}
        title="删除报告" description="删除后报告内容与导出文件将不可访问。" size="sm"
        footer={<><Button variant="ghost" onClick={() => setDeleteTarget(null)}>取消</Button><Button variant="danger" loading={deleteMut.isPending} onClick={() => deleteTarget && deleteMut.mutate(Number(deleteTarget.id))}>确认删除</Button></>}
      >
        {deleteTarget ? <p className="text-body text-ink-2">确定删除报告 <span className="font-medium text-ink-1">{deleteTarget.title}</span> 吗？</p> : null}
      </Modal>

      <Modal
        open={batch.open} onOpenChange={(o) => { if (!o) batch.cancel(); }}
        title={`批量删除 ${batch.count} 份报告？`} description="删除后所选报告的正文与导出文件将不可访问，操作不可恢复。" size="sm"
        footer={<><Button variant="ghost" onClick={batch.cancel} disabled={batch.busy}>取消</Button><Button variant="danger" loading={batch.busy} onClick={() => void batch.confirm()}>确认删除 {batch.count} 份</Button></>}
      >
        {batch.error ? <Banner tone="danger">{batch.error}</Banner> : null}
        <p className="text-body text-ink-2">已选 <span className="font-mono font-medium text-ink-1">{batch.count}</span> 份报告，确认批量删除？</p>
      </Modal>
    </div>
  );
}
