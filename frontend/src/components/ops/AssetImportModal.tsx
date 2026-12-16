// 资产导入向导：模板 → 预览校验（dry_run）→ 执行导入
import { useRef, useState } from 'react';
import { CheckCircle2, Download, FileUp, RefreshCw } from 'lucide-react';
import { Banner, Button, Field, Modal, Select, Tag } from '@/components/ui';
import { SectionCard } from '@/components/domain';
import { errorMessage } from '@/api/client';
import { assetsApi } from '@/api/ops/assets';
import { OpsErrorBanner } from '@/components/ops/common';
import type { AssetImportResult } from '@/types/ops';

const CSV_TEMPLATE = `ip,mac,hostname,os_guess,device_type,vendor,model,importance,owner,department,group_name,tags,is_internal,notes
10.20.1.10,00:1A:2B:3C:4D:5E,web-01,Ubuntu 22.04,server,Dell,PowerEdge R740,high,张三,运维部,核心业务,web|prod,true,对外 Web 服务
10.20.1.25,00:1A:2B:3C:4D:5F,db-01,CentOS 7,server,Huawei,TaiShan 200,high,李四,运维部,核心业务,db|prod,true,核心数据库
192.168.10.8,AA:BB:CC:DD:EE:01,printer-3f,Windows 10,printer,HP,LaserJet Pro,low,王五,行政部,办公终端,printer,true,三楼打印机`;

const JSON_TEMPLATE = JSON.stringify(
  [
    {
      ip: '10.20.1.10',
      mac: '00:1A:2B:3C:4D:5E',
      hostname: 'web-01',
      os_guess: 'Ubuntu 22.04',
      device_type: 'server',
      vendor: 'Dell',
      model: 'PowerEdge R740',
      importance: 'high',
      owner: '张三',
      department: '运维部',
      group_name: '核心业务',
      tags: ['web', 'prod'],
      is_internal: true,
      notes: '对外 Web 服务',
    },
  ],
  null,
  2,
);

const MAX_FILE_BYTES = 10 * 1024 * 1024;

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export interface AssetImportModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onImported?: () => void;
}

interface StepState {
  summary: AssetImportResult | null;
}

export function AssetImportModal({ open, onOpenChange, onImported }: AssetImportModalProps) {
  const fileRef = useRef<HTMLInputElement | null>(null);
  const [format, setFormat] = useState<'csv' | 'json'>('csv');
  const [content, setContent] = useState('');
  const [mode, setMode] = useState<'skip' | 'upsert'>('skip');
  const [fileName, setFileName] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<'preview' | 'import' | null>(null);
  const [preview, setPreview] = useState<StepState | null>(null);
  const [result, setResult] = useState<AssetImportResult | null>(null);

  const resetAll = () => {
    setFormat('csv');
    setContent('');
    setMode('skip');
    setFileName(null);
    setError(null);
    setBusy(null);
    setPreview(null);
    setResult(null);
  };

  const close = () => {
    if (busy) return;
    onOpenChange(false);
  };

  const validateLocal = (): string | null => {
    const text = content.trim();
    if (!text) return '请粘贴资产数据或选择要上传的文件';
    if (text.length > MAX_FILE_BYTES) return '内容过大（超过 10 MB），请拆分后导入';
    if (format === 'json') {
      try {
        const parsed = JSON.parse(text) as unknown;
        const arr = Array.isArray(parsed) ? parsed : (parsed as { items?: unknown })?.items;
        if (!Array.isArray(arr)) return 'JSON 内容应为资产对象数组，或 { "items": [...] } 结构';
        if (arr.length === 0) return 'JSON 数组为空，没有可导入的资产';
      } catch {
        return 'JSON 解析失败，请检查 JSON 语法（引号、逗号、括号）';
      }
    } else {
      const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '');
      if (lines.length < 2) return 'CSV 至少需要表头行与一行数据';
      if (!lines[0].toLowerCase().includes('ip')) return 'CSV 表头缺少 ip 列（模板表头：ip,mac,hostname,os_guess,device_type,vendor,model,importance,owner,department,group_name,tags,is_internal,notes）';
    }
    return null;
  };

  const onPickFile = async (file: File | null | undefined) => {
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      setError('文件超过 10 MB，请拆分后导入');
      return;
    }
    try {
      const text = await file.text();
      setContent(text);
      setFileName(file.name);
      setPreview(null);
      setResult(null);
      setError(null);
      const lower = file.name.toLowerCase();
      if (lower.endsWith('.json')) setFormat('json');
      else if (lower.endsWith('.csv')) setFormat('csv');
    } catch {
      setError('读取文件失败，请确认文件为 UTF-8 文本');
    }
  };

  const runPreview = async () => {
    const msg = validateLocal();
    if (msg) {
      setError(msg);
      return;
    }
    setBusy('preview');
    setError(null);
    setResult(null);
    try {
      const res = await assetsApi.importAssets({ format, content, mode, dry_run: true });
      setPreview({ summary: res });
    } catch (err) {
      setError(errorMessage(err, '预览校验失败'));
      setPreview(null);
    } finally {
      setBusy(null);
    }
  };

  const runImport = async () => {
    const msg = validateLocal();
    if (msg) {
      setError(msg);
      return;
    }
    setBusy('import');
    setError(null);
    try {
      const res = await assetsApi.importAssets({ format, content, mode, dry_run: false });
      setResult(res);
      const failed = res.failed ?? 0;
      setPreview(null);
      if (failed === 0) onImported?.();
    } catch (err) {
      setError(errorMessage(err, '导入失败'));
    } finally {
      setBusy(null);
    }
  };

  const errors = (result ?? preview?.summary)?.errors ?? [];
  const summary = result ?? preview?.summary;

  return (
    <Modal
      open={open}
      onOpenChange={(o) => {
        if (!o) close();
        else resetAll();
      }}
      title="导入资产（向导）"
      description="支持 CSV / JSON 批量导入：先下载模板填写，再上传或粘贴内容进行预览校验，确认无误后执行导入。"
      size="lg"
      footer={
        <>
          <Button variant="ghost" size="md" onClick={close} disabled={busy != null}>
            关闭
          </Button>
          {result ? (
            <>
              <Button
                variant="secondary"
                size="md"
                icon={<RefreshCw size={13} />}
                disabled={busy != null}
                onClick={() => {
                  setResult(null);
                  setPreview(null);
                  setError(null);
                }}
              >
                继续导入
              </Button>
              <Button variant="primary" size="md" onClick={close}>
                完成
              </Button>
            </>
          ) : (
            <>
              <Button variant="secondary" size="md" icon={<RefreshCw size={13} />} loading={busy === 'preview'} disabled={busy === 'import'} onClick={() => void runPreview()}>
                校验预览
              </Button>
              <Button
                variant="primary"
                size="md"
                icon={<FileUp size={13} />}
                loading={busy === 'import'}
                disabled={busy === 'preview' || (preview != null && (preview.summary?.failed ?? 0) > 0 && (preview.summary?.created ?? 0) + (preview.summary?.updated ?? 0) === 0)}
                onClick={() => void runImport()}
              >
                执行导入
              </Button>
            </>
          )}
        </>
      }
    >
      <div className="space-y-3">
        {error ? <Banner tone="danger">{error}</Banner> : null}
        {result ? (
          <Banner tone={(result.failed ?? 0) > 0 ? 'warn' : 'info'} icon={<CheckCircle2 size={14} />}>
            导入完成：共处理 {result.total ?? 0} 条，新增 {result.created ?? 0}，更新 {result.updated ?? 0}，跳过 {result.skipped ?? 0}，失败 {result.failed ?? 0}。
          </Banner>
        ) : (
          <Banner tone="info" inline>
            导入仅创建/更新资产台账，不会主动探测主机；字段约束见下方说明。CSV 中 tags 用竖线 <span className="font-mono">|</span> 分隔。
          </Banner>
        )}

        {!result ? (
          <>
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="数据格式" htmlFor="asset-import-format">
                <Select
                  id="asset-import-format"
                  value={format}
                  onChange={(e) => {
                    setFormat(e.target.value as 'csv' | 'json');
                    setPreview(null);
                  }}
                >
                  <option value="csv">CSV（逗号分隔）</option>
                  <option value="json">JSON（对象数组）</option>
                </Select>
              </Field>
              <Field label="同名/同 IP 冲突时" htmlFor="asset-import-mode" hint="skip 跳过已存在资产；upsert 覆盖更新">
                <Select
                  id="asset-import-mode"
                  value={mode}
                  onChange={(e) => {
                    setMode(e.target.value as 'skip' | 'upsert');
                    setPreview(null);
                  }}
                >
                  <option value="skip">跳过（skip）</option>
                  <option value="upsert">更新（upsert）</option>
                </Select>
              </Field>
              <Field label="模板下载">
                <div className="flex flex-wrap gap-2">
                  <Button variant="secondary" size="sm" icon={<Download size={12} />} onClick={() => downloadText('assets-template.csv', CSV_TEMPLATE, 'text/csv;charset=utf-8')}>
                    CSV 模板
                  </Button>
                  <Button variant="secondary" size="sm" icon={<Download size={12} />} onClick={() => downloadText('assets-template.json', JSON_TEMPLATE, 'application/json')}>
                    JSON 模板
                  </Button>
                </div>
              </Field>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <input
                ref={fileRef}
                type="file"
                accept=".csv,.json,text/csv,application/json"
                className="sr-only"
                onChange={(e) => {
                  void onPickFile(e.target.files?.[0]);
                  e.target.value = '';
                }}
              />
              <Button variant="secondary" size="sm" icon={<FileUp size={13} />} onClick={() => fileRef.current?.click()}>
                选择文件（≤10 MB）
              </Button>
              {fileName ? (
                <Tag tone="cyan" title={fileName}>
                  已选择：{fileName}
                </Tag>
              ) : (
                <span className="text-caption text-ink-3">或直接在下方粘贴内容</span>
              )}
            </div>

            <Field label="资产数据内容" htmlFor="asset-import-content" hint="UTF-8 文本；CSV 首行为表头，JSON 为对象数组">
              <textarea
                id="asset-import-content"
                value={content}
                onChange={(e) => {
                  setContent(e.target.value);
                  setPreview(null);
                }}
                rows={9}
                spellCheck={false}
                placeholder={format === 'csv' ? CSV_TEMPLATE : JSON_TEMPLATE}
                className="tj-scroll w-full resize-y rounded-md border border-line-2 bg-bg-3 px-3 py-2 font-mono text-small text-ink-1 placeholder:text-ink-4 focus:border-cyan-500 focus:outline-none focus:ring-2 focus:ring-[color:var(--tj-focus-ring)]"
              />
            </Field>
          </>
        ) : null}

        {preview?.summary && !result ? (
          <SectionCard title="校验预览（dry_run，未写入）" padding="sm" tone="gold">
            <div className="mb-2 flex flex-wrap gap-2 text-caption">
              <Tag tone="neutral">共 {preview.summary.total ?? 0} 条</Tag>
              <Tag tone="ok">将新增 {preview.summary.created ?? 0}</Tag>
              <Tag tone="cyan">将更新 {preview.summary.updated ?? 0}</Tag>
              <Tag tone="neutral">将跳过 {preview.summary.skipped ?? 0}</Tag>
              <Tag tone={(preview.summary.failed ?? 0) > 0 ? 'cinnabar' : 'neutral'}>失败 {preview.summary.failed ?? 0}</Tag>
            </div>
            <div className="text-caption text-ink-3">确认无误后点击右下角「执行导入」。失败行会被跳过，不会中断其余数据的导入。</div>
          </SectionCard>
        ) : null}

        {summary && errors.length > 0 ? (
          <SectionCard title={`错误明细（${errors.length} 条）`} padding="sm">
            <div className="tj-scroll max-h-[220px] overflow-y-auto">
              <table className="w-full text-caption">
                <thead>
                  <tr className="border-b border-line-1 text-left text-ink-3">
                    <th className="w-16 py-1.5 pr-2 font-medium">行号</th>
                    <th className="w-28 py-1.5 pr-2 font-medium">字段</th>
                    <th className="py-1.5 font-medium">错误信息</th>
                  </tr>
                </thead>
                <tbody>
                  {errors.slice(0, 200).map((e, idx) => (
                    <tr key={idx} className="border-b border-line-1 last:border-0">
                      <td className="py-1.5 pr-2 font-mono text-ink-2">{e.line ?? e.index ?? idx + 1}</td>
                      <td className="py-1.5 pr-2 font-mono text-ink-3">{e.field ?? '—'}</td>
                      <td className="py-1.5 text-sev-high">{e.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {errors.length > 200 ? <div className="mt-2 text-caption text-ink-3">仅显示前 200 条错误，共 {errors.length} 条。</div> : null}
            </div>
          </SectionCard>
        ) : null}

        {result && (result.failed ?? 0) > 0 && errors.length === 0 ? (
          <div className="text-caption text-ink-3">有 {result.failed} 条记录导入失败但服务端未返回明细。</div>
        ) : null}
      </div>
    </Modal>
  );
}
