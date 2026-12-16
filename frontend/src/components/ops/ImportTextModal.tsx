// 通用文本导入向导（JSON / CSV / TXT 粘贴或选文件 → 预览/校验 → 导入）
// 供：IDS/AV 规则导入、IOC 导入、资产导入复用；服务端 dry_run 完成校验并返回逐条错误。
import { useRef, useState } from 'react';
import type { ChangeEvent, ReactNode } from 'react';
import { CheckCircle2, Download, FileText, Upload } from 'lucide-react';
import { Banner, Button, Field, Modal, Radio, Tag, Textarea } from '@/components/ui';
import { errorMessage } from '@/api/client';
import { saveBlob } from '@/api/ops/download';
import type { ImportErrorItem } from '@/types/ops';

export interface ImportSummary {
  total?: number;
  created?: number;
  updated?: number;
  skipped?: number;
  failed?: number;
  errors?: ImportErrorItem[];
  dry_run?: boolean;
  [extra: string]: unknown;
}

export interface ImportTextModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description?: ReactNode;
  /** 模板下载文件名与内容 */
  templateName: string;
  templateContent: string;
  placeholder?: string;
  accept?: string;
  hint?: ReactNode;
  /** 服务端模式（skip / upsert）是否需要展示：资产导入固定为必选 */
  modeHint?: ReactNode;
  submitLabel?: string;
  onSubmit: (content: string, mode: 'skip' | 'upsert', dryRun: boolean) => Promise<ImportSummary>;
  onImported?: (result: ImportSummary) => void;
}

const DEFAULT_PLACEHOLDER = '在此粘贴导入内容，或点击右上角「选择文件」载入本地文件…';

export function ImportTextModal({
  open,
  onOpenChange,
  title,
  description,
  templateName,
  templateContent,
  placeholder = DEFAULT_PLACEHOLDER,
  accept = '.json,.csv,.txt',
  hint,
  modeHint,
  submitLabel = '导入',
  onSubmit,
  onImported,
}: ImportTextModalProps) {
  const [content, setContent] = useState('');
  const [mode, setMode] = useState<'skip' | 'upsert'>('skip');
  const [fileName, setFileName] = useState<string | null>(null);
  const [result, setResult] = useState<ImportSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'preview' | 'import' | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  const reset = () => {
    setContent('');
    setMode('skip');
    setFileName(null);
    setResult(null);
    setError(null);
    setBusy(null);
  };

  const handleOpenChange = (next: boolean) => {
    if (!next) reset();
    onOpenChange(next);
  };

  const handleFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      setError('文件不能超过 10 MB，请拆分后导入');
      return;
    }
    try {
      const text = await file.text();
      setContent(text);
      setFileName(file.name);
      setResult(null);
      setError(null);
    } catch {
      setError('无法读取所选文件，请确认文件为 UTF-8 文本');
    }
  };

  const run = async (dryRun: boolean) => {
    if (!content.trim()) {
      setError('请先粘贴或选择导入内容');
      return;
    }
    setError(null);
    setBusy(dryRun ? 'preview' : 'import');
    try {
      const res = await onSubmit(content, mode, dryRun);
      setResult(res);
      if (!dryRun && !res.dry_run) onImported?.(res);
    } catch (err) {
      setError(errorMessage(err, dryRun ? '校验失败' : '导入失败'));
    } finally {
      setBusy(null);
    }
  };

  const downloadTemplate = () => {
    const isCsv = templateName.toLowerCase().endsWith('.csv');
    saveBlob(new Blob([templateContent], { type: isCsv ? 'text/csv;charset=utf-8' : 'application/json;charset=utf-8' }), templateName);
  };

  const errors = result?.errors ?? [];

  return (
    <Modal
      open={open}
      onOpenChange={handleOpenChange}
      title={title}
      description={description}
      size="lg"
      footer={
        <>
          <Button variant="ghost" onClick={() => handleOpenChange(false)} disabled={busy !== null}>
            关闭
          </Button>
          <Button variant="secondary" loading={busy === 'preview'} disabled={busy !== null || !content.trim()} onClick={() => void run(true)}>
            校验预览
          </Button>
          <Button variant="primary" icon={<Upload size={14} />} loading={busy === 'import'} disabled={busy !== null || !content.trim()} onClick={() => void run(false)}>
            {submitLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {hint ? <Banner tone="info">{hint}</Banner> : null}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-small text-ink-3">
            <FileText size={14} />
            {fileName ? <span className="text-ink-2">已载入：{fileName}</span> : <span>支持粘贴或选择文件（{accept}）</span>}
          </div>
          <div className="flex items-center gap-2">
            <input ref={fileRef} type="file" accept={accept} className="hidden" onChange={(e) => void handleFile(e)} aria-label="选择导入文件" />
            <Button size="sm" variant="secondary" icon={<Upload size={13} />} onClick={() => fileRef.current?.click()} disabled={busy !== null}>
              选择文件
            </Button>
            <Button size="sm" variant="ghost" icon={<Download size={13} />} onClick={downloadTemplate}>
              下载模板
            </Button>
          </div>
        </div>

        <Field label="导入内容" required htmlFor="import-content">
          <Textarea
            id="import-content"
            value={content}
            onChange={(e) => {
              setContent(e.target.value);
              setResult(null);
              setError(null);
            }}
            rows={10}
            placeholder={placeholder}
            className="font-mono text-[12px] leading-5"
            spellCheck={false}
          />
        </Field>

        <div className="flex flex-wrap items-center gap-x-6 gap-y-2">
          <div className="flex items-center gap-3">
            <span className="text-small text-ink-2">已存在的数据</span>
            <Radio name="import-mode" value="skip" checked={mode === 'skip'} onChange={() => setMode('skip')} label="跳过（skip）" />
            <Radio name="import-mode" value="upsert" checked={mode === 'upsert'} onChange={() => setMode('upsert')} label="覆盖更新（upsert）" />
          </div>
          {modeHint ? <span className="text-caption text-ink-3">{modeHint}</span> : null}
        </div>

        {error ? <Banner tone="danger">{error}</Banner> : null}

        {result ? (
          <div className="rounded-md border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-3)_60%,transparent)] p-3">
            <div className="flex flex-wrap items-center gap-2">
              {result.dry_run ? (
                <Tag tone="gold">校验预览（未写入）</Tag>
              ) : (
                <Tag tone="ok" icon={<CheckCircle2 size={12} />}>
                  导入完成
                </Tag>
              )}
              <span className="text-small text-ink-2">共 {result.total ?? '—'} 条</span>
              <Tag tone="cyan">新增 {result.created ?? 0}</Tag>
              <Tag tone="blue">更新 {result.updated ?? 0}</Tag>
              <Tag tone="neutral">跳过 {result.skipped ?? 0}</Tag>
              <Tag tone={result.failed ? 'cinnabar' : 'neutral'}>失败 {result.failed ?? 0}</Tag>
            </div>
            {errors.length > 0 ? (
              <div className="mt-3 max-h-48 overflow-y-auto rounded-sm border border-line-1 bg-[color-mix(in_srgb,var(--tj-bg-0)_60%,transparent)] tj-scroll">
                <table className="w-full text-left text-caption">
                  <thead className="sticky top-0 bg-bg-3 text-ink-3">
                    <tr>
                      <th className="px-2 py-1.5 font-medium">位置</th>
                      <th className="px-2 py-1.5 font-medium">字段</th>
                      <th className="px-2 py-1.5 font-medium">原因</th>
                    </tr>
                  </thead>
                  <tbody>
                    {errors.slice(0, 200).map((item, idx) => (
                      <tr key={idx} className="border-t border-line-1 align-top">
                        <td className="whitespace-nowrap px-2 py-1 font-mono text-ink-3">
                          {item.line !== undefined ? `第 ${item.line} 行` : item.index !== undefined ? `第 ${item.index + 1} 条` : '—'}
                        </td>
                        <td className="whitespace-nowrap px-2 py-1 font-mono text-ink-2">{item.field || '—'}</td>
                        <td className="px-2 py-1 text-ink-2">{item.message}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
                {errors.length > 200 ? <div className="px-2 py-1 text-caption text-ink-3">仅展示前 200 条错误，共 {errors.length} 条</div> : null}
              </div>
            ) : null}
          </div>
        ) : null}
      </div>
    </Modal>
  );
}
