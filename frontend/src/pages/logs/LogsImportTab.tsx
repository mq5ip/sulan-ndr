// 日志导入：文件上传、服务端目录导入与解析预览
import { useRef, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { FileUp, FlaskConical, FolderInput, RefreshCw } from 'lucide-react';
import { Banner, Button, DataTable, Field, Input, Select, Tag, Textarea, type DataTableColumn } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { RoleButton, Dash } from '@/components/ops/common';
import { logsApi } from '@/api/ops/logs';
import { errorMessage } from '@/api/client';
import { formatNumber } from '@/lib/format';
import { toast } from '@/stores/toast';

const FORMATS = ['auto', 'rfc3164', 'rfc5424', 'cef', 'leef', 'json', 'kv'];
const SEVERITY_LABEL: Record<string, string> = { critical: '严重', high: '高危', medium: '中危', low: '低危', info: '信息', unknown: '未知' };

interface PreviewRow {
  line: number; raw_preview: string; parse_status: string; parse_error?: string | null; format?: string | null;
  event_time?: string | null; host?: string | null; severity?: string | null; src_ip?: string | null; dst_ip?: string | null;
  user_name?: string | null; action?: string | null; log_type?: string | null; message?: string | null;
}

interface ImportResult {
  source_id?: number; source_name?: string; total?: number; imported?: number; parsed?: number; failed?: number;
  errors?: { line?: number; message?: string }[]; duration_ms?: number; files?: number; directory?: string;
  file_results?: { file?: string; total?: number; parsed?: number; failed?: number }[];
}

export function LogsImportTab({ onGoEntries }: { onGoEntries?: (sourceId: number | null) => void }) {
  const qc = useQueryClient();
  const sourcesQuery = useQuery({ queryKey: ['ops', 'logs', 'sources', 'all'], queryFn: () => logsApi.sources({ page: 1, page_size: 100 }) });
  const sourceOptions: Record<string, any>[] = Array.isArray(sourcesQuery.data?.items) ? sourcesQuery.data.items : [];

  // ---- 解析预览 ----
  const [previewRaw, setPreviewRaw] = useState('');
  const [previewFormat, setPreviewFormat] = useState('auto');
  const [previewError, setPreviewError] = useState<string | null>(null);
  const previewMut = useMutation({
    mutationFn: () => {
      if (!previewRaw.trim()) throw new Error('请输入要预览的日志内容');
      const linesCount = previewRaw.split(/\r?\n/).filter((l) => l.trim()).length;
      if (linesCount > 50) throw new Error(`一次最多预览 50 条日志（当前 ${linesCount} 条），请缩减内容后重试`);
      return logsApi.preview({ raw: previewRaw, format: previewFormat });
    },
    onMutate: () => setPreviewError(null),
    onError: (e) => setPreviewError(errorMessage(e, '预览失败')),
  });
  const previewData = previewMut.data as Record<string, any> | undefined;
  const previewRows: PreviewRow[] = Array.isArray(previewData?.results) ? previewData.results : [];

  // ---- 文件导入 ----
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [fileFormat, setFileFormat] = useState('auto');
  const [fileSourceId, setFileSourceId] = useState('');
  const [fileResult, setFileResult] = useState<ImportResult | null>(null);
  const [fileError, setFileError] = useState<string | null>(null);
  const fileMut = useMutation({
    mutationFn: () => {
      if (!file) throw new Error('请选择要导入的日志文件');
      const form = new FormData();
      form.append('file', file);
      form.append('format', fileFormat);
      if (fileSourceId) form.append('source_id', fileSourceId);
      return logsApi.importFile(form);
    },
    onMutate: () => { setFileError(null); setFileResult(null); },
    onSuccess: (data) => { setFileResult(data as ImportResult); toast.success('日志文件导入完成'); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    onError: (e) => setFileError(errorMessage(e, '导入失败')),
  });

  // ---- 目录导入 ----
  const [dirPath, setDirPath] = useState('');
  const [dirFormat, setDirFormat] = useState('auto');
  const [dirSourceId, setDirSourceId] = useState('');
  const [dirResult, setDirResult] = useState<ImportResult | null>(null);
  const [dirError, setDirError] = useState<string | null>(null);
  const dirMut = useMutation({
    mutationFn: () => {
      if (!dirPath.trim()) throw new Error('请填写服务端目录路径');
      const body: Record<string, unknown> = { path: dirPath.trim(), format: dirFormat };
      if (dirSourceId) body.source_id = Number(dirSourceId);
      return logsApi.importDir(body);
    },
    onMutate: () => { setDirError(null); setDirResult(null); },
    onSuccess: (data) => { setDirResult(data as ImportResult); toast.success('目录日志导入完成'); void qc.invalidateQueries({ queryKey: ['ops', 'logs'] }); },
    onError: (e) => setDirError(errorMessage(e, '目录导入失败')),
  });

  const previewColumns: DataTableColumn<PreviewRow>[] = [
    { id: 'line', header: '行', width: 52, cell: (r) => <span className="font-mono text-ink-3">#{r.line}</span> },
    { id: 'status', header: '状态', width: 84, cell: (r) => <Tag tone={r.parse_status === 'parsed' ? 'ok' : 'cinnabar'}>{r.parse_status === 'parsed' ? '已解析' : '失败'}</Tag> },
    { id: 'format', header: '识别格式', width: 92, cell: (r) => <span className="font-mono text-[11px] text-ink-2">{(r.format || '—').toUpperCase()}</span> },
    { id: 'time', header: '事件时间', width: 170, cell: (r) => <span className="font-mono text-[11px] text-ink-2">{r.event_time || '—'}</span> },
    { id: 'host', header: '主机 / 来源', width: 150, cell: (r) => <div className="min-w-0"><div className="truncate text-ink-2">{r.host || '—'}</div><div className="truncate font-mono text-[11px] text-ink-3">{r.src_ip ? `${r.src_ip}${r.dst_ip ? ' → ' + r.dst_ip : ''}` : ''}</div></div> },
    { id: 'severity', header: '级别', width: 72, cell: (r) => <span className="text-ink-2">{SEVERITY_LABEL[r.severity || 'unknown'] ?? r.severity}</span> },
    { id: 'message', header: '解析结果', cell: (r) => (<div className="min-w-0"><div className="truncate text-ink-1" title={r.message || ''}>{r.message || r.raw_preview}</div>{r.parse_error ? <div className="truncate text-[11px] text-cinnabar-300">{r.parse_error}</div> : null}</div>) },
  ];

  const renderResult = (result: ImportResult) => (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Banner tone={result.failed ? 'warn' : 'info'} className="flex-1">
          导入完成：共 {result.imported ?? result.total ?? 0} 条 · 解析成功 {result.parsed ?? 0} 条 · 失败 {result.failed ?? 0} 条
          {result.duration_ms != null ? ` · 耗时 ${result.duration_ms} ms` : ''}
          {result.source_name ? ` · 日志源「${result.source_name}」` : ''}
        </Banner>
        {result.source_id != null && onGoEntries ? <Button size="sm" variant="secondary" onClick={() => onGoEntries(result.source_id ?? null)}>查看该源日志</Button> : null}
      </div>
      {result.file_results && result.file_results.length > 0 ? (
        <div className="overflow-hidden rounded-md border border-line-1">
          <table className="w-full text-[12px]">
            <thead className="bg-bg-2 text-ink-3"><tr><th className="px-3 py-1.5 text-left font-medium">文件</th><th className="px-3 py-1.5 text-right font-medium">总条数</th><th className="px-3 py-1.5 text-right font-medium">已解析</th><th className="px-3 py-1.5 text-right font-medium">失败</th></tr></thead>
            <tbody>{result.file_results.slice(0, 50).map((f, i) => (
              <tr key={i} className="border-t border-line-1"><td className="px-3 py-1.5 font-mono text-ink-2">{f.file || '—'}</td><td className="px-3 py-1.5 text-right font-mono">{f.total ?? 0}</td><td className="px-3 py-1.5 text-right font-mono">{f.parsed ?? 0}</td><td className="px-3 py-1.5 text-right font-mono">{f.failed ?? 0}</td></tr>
            ))}</tbody>
          </table>
        </div>
      ) : null}
      {result.errors && result.errors.length > 0 ? (
        <div>
          <div className="mb-1.5 text-caption font-medium uppercase tracking-wider text-ink-3">失败明细（最多显示 {result.errors.length} 条）</div>
          <div className="max-h-56 space-y-1 overflow-auto rounded-md border border-line-1 bg-bg-1 p-2">
            {result.errors.map((e, i) => (<div key={i} className="flex gap-2 text-[12px]"><span className="w-12 shrink-0 font-mono text-ink-3">{e.line != null ? `第 ${e.line} 行` : '—'}</span><span className="text-cinnabar-300">{e.message || '解析失败'}</span></div>))}
          </div>
        </div>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-4">
      <div className="grid gap-4 xl:grid-cols-2">
        {/* 文件导入 */}
        <SectionCard title="上传日志文件" description="选择本地日志文件（≤ 50MB），按指定格式逐行解析并入库；不选日志源时将自动创建 upload:<文件名> 来源。" tone="gold">
          <div className="space-y-3">
            {fileError ? <Banner tone="danger">{fileError}</Banner> : null}
            <Field label="日志文件" required hint="支持 .log / .txt / .json / .csv / .cef 等文本日志，单文件 ≤ 50MB">
              <div className="flex flex-wrap items-center gap-2">
                <input ref={fileRef} type="file" className="hidden" aria-label="选择日志文件" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setFileResult(null); setFileError(null); }} />
                <Button size="sm" variant="secondary" icon={<FileUp size={14} />} onClick={() => fileRef.current?.click()}>选择文件</Button>
                <span className="min-w-0 flex-1 truncate text-[12px] text-ink-2">{file ? `${file.name}（${formatNumber(Math.ceil(file.size / 1024))} KB）` : '尚未选择文件'}</span>
              </div>
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="解析格式">
                <Select value={fileFormat} onChange={(e) => setFileFormat(e.target.value)}>{FORMATS.map((f) => <option key={f} value={f}>{f === 'auto' ? 'auto（自动识别）' : f.toUpperCase()}</option>)}</Select>
              </Field>
              <Field label="导入到日志源" hint="留空则自动创建来源">
                <Select value={fileSourceId} onChange={(e) => setFileSourceId(e.target.value)}>
                  <option value="">自动创建来源</option>
                  {sourceOptions.map((s) => <option key={s.id} value={String(s.id)}>#{s.id} {s.name}</option>)}
                </Select>
              </Field>
            </div>
            <div className="flex items-center justify-end gap-2">
              <RoleButton minRole="analyst" variant="primary" icon={<FileUp size={14} />} loading={fileMut.isPending} onClick={() => fileMut.mutate()}>导入文件</RoleButton>
            </div>
            {fileResult ? renderResult(fileResult) : null}
          </div>
        </SectionCard>

        {/* 目录导入 */}
        <SectionCard title="导入服务端目录" description="导入后端主机上指定目录内的日志文件（如离线拷贝的日志归档），同样支持指定格式与目标日志源。">
          <div className="space-y-3">
            {dirError ? <Banner tone="danger">{dirError}</Banner> : null}
            <Field label="目录路径" required hint="后端服务所在主机上的目录绝对路径或数据目录相对路径">
              <Input value={dirPath} onChange={(e) => setDirPath(e.target.value)} placeholder="例如 /var/log/ndr/import 或 logs/incoming" className="font-mono text-[12px]" />
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="解析格式">
                <Select value={dirFormat} onChange={(e) => setDirFormat(e.target.value)}>{FORMATS.map((f) => <option key={f} value={f}>{f === 'auto' ? 'auto（自动识别）' : f.toUpperCase()}</option>)}</Select>
              </Field>
              <Field label="导入到日志源" hint="留空则自动创建来源">
                <Select value={dirSourceId} onChange={(e) => setDirSourceId(e.target.value)}>
                  <option value="">自动创建来源</option>
                  {sourceOptions.map((s) => <option key={s.id} value={String(s.id)}>#{s.id} {s.name}</option>)}
                </Select>
              </Field>
            </div>
            <div className="flex items-center justify-end gap-2">
              <RoleButton minRole="analyst" variant="primary" icon={<FolderInput size={14} />} loading={dirMut.isPending} onClick={() => dirMut.mutate()}>导入目录</RoleButton>
            </div>
            {dirResult ? renderResult(dirResult) : null}
          </div>
        </SectionCard>
      </div>

      {/* 解析预览 */}
      <SectionCard title="解析预览" description="粘贴最多 50 条日志进行解析试跑，不会写入数据库；用于在接入前确认格式识别与字段抽取效果。" tone="gold">
        <div className="space-y-3">
          {previewError ? <Banner tone="danger">{previewError}</Banner> : null}
          <Field label="日志内容" hint="每行一条日志，最多 50 条">
            <Textarea rows={6} value={previewRaw} onChange={(e) => setPreviewRaw(e.target.value)} className="font-mono text-[12px]" placeholder={'2026-01-15 08:00:07 blocked 10.0.0.5 -> 203.0.113.9:443\n{"timestamp":"2026-01-15T08:00:07Z","src_ip":"10.0.0.5","dst_ip":"203.0.113.9","action":"allow"}'} />
          </Field>
          <div className="flex flex-wrap items-end justify-between gap-2">
            <Field label="解析格式" className="w-44">
              <Select value={previewFormat} onChange={(e) => setPreviewFormat(e.target.value)}>{FORMATS.map((f) => <option key={f} value={f}>{f === 'auto' ? 'auto（自动识别）' : f.toUpperCase()}</option>)}</Select>
            </Field>
            <div className="flex items-center gap-2">
              <Button size="sm" variant="ghost" icon={<RefreshCw size={13} />} onClick={() => { setPreviewRaw(''); previewMut.reset(); setPreviewError(null); }}>清空</Button>
              <RoleButton minRole="analyst" variant="primary" icon={<FlaskConical size={14} />} loading={previewMut.isPending} onClick={() => previewMut.mutate()}>预览解析</RoleButton>
            </div>
          </div>
          {previewData ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-2 text-[12px]">
                <Tag tone="outline">格式 {(previewData.format || previewFormat).toUpperCase()}</Tag>
                <Tag tone="neutral">共 {previewData.count ?? previewRows.length} 条</Tag>
                <Tag tone="ok">成功 {previewData.parsed ?? 0}</Tag>
                <Tag tone={(previewData.failed ?? 0) > 0 ? 'cinnabar' : 'neutral'}>失败 {previewData.failed ?? 0}</Tag>
              </div>
              <DataTable columns={previewColumns} data={previewRows} rowKey={(r) => String(r.line)} bare emptyTitle="无可预览结果" emptyDescription="没有解析出日志记录。" />
            </div>
          ) : null}
        </div>
      </SectionCard>
      <Dash />
    </div>
  );
}
